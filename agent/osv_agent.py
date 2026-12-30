"""OSV agent implementation"""

import collections
import datetime
import json
import logging
import mimetypes
import os
import pathlib
import re
import subprocess
import typing
from collections.abc import Iterable
from urllib import parse

import magic
import requests
from ostorlab.agent import agent
from ostorlab.agent import definitions as agent_definitions
from ostorlab.agent.message import message as m
from ostorlab.agent.mixins import agent_report_vulnerability_mixin
from ostorlab.agent.mixins import agent_report_vulnerability_mixin as vuln_mixin
from ostorlab.assets import android_store, domain_name, ios_store, ipv4, ipv6
from ostorlab.assets import repository as repository_asset
from ostorlab.assets import repository_archive as repository_archive_asset
from ostorlab.runtimes import definitions as runtime_definitions
from rich import logging as rich_logging

from agent import (
    alpine_release,
    end_of_life,
    hotpatch,
    osv_output_handler,
    sbom,
    utils,
)
from agent.api_manager import osv_service_api, reporting_engine_api

SUPPORTED_OSV_FILE_NAMES = [
    "buildscript-gradle.lockfile",
    "Cargo.lock",
    "composer.lock",
    "conan.lock",
    "Gemfile.lock",
    "go.mod",
    "gradle.lockfile",
    "mix.lock",
    "Pipfile.lock",
    "package-lock.json",
    "packages.lock.json",
    "pnpm-lock.yaml",
    "poetry.lock",
    "pdm.lock",
    "pom.xml",
    "pubspec.lock",
    "requirements.txt",
    "renv.lock",
    "yarn.lock",
    "verification-metadata.xml",
]

_SUPPORTED_FILE_NAMES_LOWER = {name.lower(): name for name in SUPPORTED_OSV_FILE_NAMES}

ALPINE_BRANCH_ECOSYSTEMS = [
    "Alpine:v3.17",
    "Alpine:v3.18",
    "Alpine:v3.19",
    "Alpine:v3.20",
    "Alpine:v3.21",
    "Alpine:v3.22",
    "Alpine:v3.23",
    "Alpine:v3.24",
    "Alpine:v3.25",
]

NATIVE_LIBRARY_ECOSYSTEMS = ["OSS-Fuzz", "Alpine", "Debian", "Linux", "Bitnami"]

OSV_ECOSYSTEM_MAPPING = {
    "JAVASCRIPT_LIBRARY": ["npm"],
    "JAVA_LIBRARY": ["Maven"],
    "FLUTTER_FRAMEWORK": ["Pub"],
    "CORDOVA_FRAMEWORK": ["npm"],
    "DOTNET_FRAMEWORK": ["NuGet"],
    "IOS_FRAMEWORK": ["SwiftURL"],
    "ELF_LIBRARY": NATIVE_LIBRARY_ECOSYSTEMS,
    "MACHO_LIBRARY": [*NATIVE_LIBRARY_ECOSYSTEMS, "SwiftURL"],
    "PE_LIBRARY": NATIVE_LIBRARY_ECOSYSTEMS,
    "ALPINE_PACKAGE": ["Alpine"],
    "PYTHON_LIBRARY": ["PyPI"],
    # Wappalyzer sends its category name as the library type.
    "JavaScript libraries": ["npm"],
    "JavaScript frameworks": ["npm"],
    "UI frameworks": ["npm"],
}

# npm package names of web libraries whose display name the generic rule does not convert.
NPM_PACKAGE_NAME_OVERRIDES = {
    "angular": "@angular/core",
    "angularjs": "angular",
    "chart.js": "chart.js",
    "datatables": "datatables.net",
    "ember.js": "ember-source",
    "foundation": "foundation-sites",
    "video.js": "video.js",
}

FILE_TYPE_BLACKLIST = (
    ".car",
    ".dex",
    ".dylib",
    ".eot",
    ".gif",
    ".ico",
    ".jpeg",
    ".jpg",
    ".mobileprovision",
    ".nib",
    ".pdf",
    ".plist",
    ".png",
    ".psd",
    ".so",
    ".strings",
    ".svg",
    ".symbols",
    ".ttf",
    ".woff",
    ".woff2",
    ".zip",
)

OSV_CHECKED_EXIT_CODES = (0, 128)
OSV_COMMAND_TIMEOUT_SECONDS = 600
ASSETS_CODE_PATH = "/code"
ASSET_DIRECTORY_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
REPOSITORY_SELECTOR = "v3.asset.repository"
OSV_API_CACHE_MAX_SIZE = 1024
REPOSITORY_ARCHIVE_SELECTOR = "v3.asset.file.repository_archive"
DOMAIN_NAME_SERVICE_LIBRARY_SELECTOR = "v3.fingerprint.domain_name.service.library"
IPV4_SERVICE_LIBRARY_SELECTOR = "v3.fingerprint.ip.v4.service.library"
IPV6_SERVICE_LIBRARY_SELECTOR = "v3.fingerprint.ip.v6.service.library"
SERVICE_LIBRARY_SELECTORS = (
    DOMAIN_NAME_SERVICE_LIBRARY_SELECTOR,
    IPV4_SERVICE_LIBRARY_SELECTOR,
    IPV6_SERVICE_LIBRARY_SELECTOR,
)

REPOSITORY_DIR_BLACKLIST = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "vendor",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".tox",
    "dist",
    "build",
}

logging.basicConfig(
    format="%(message)s",
    datefmt="[%X]",
    level="INFO",
    force=True,
    handlers=[rich_logging.RichHandler(rich_tracebacks=True)],
)
logger = logging.getLogger(__name__)

# A complete, real version string: a numeric core made of at least one
# dot-separated component, optionally followed by a pre-release/build or
# distribution suffix (``-6.el8``, ``+dfsg-1``, ``-SNAPSHOT``). Bare numeric
# tokens such as ``22509`` parsed out of an ``index.html`` carry no dot and are
# not versions, so they must not reach the OSV API version-range matching.
FINGERPRINT_VERSION_PATTERN = re.compile(
    r"^[0-9]+(\.[0-9A-Za-z]+)+([-+][0-9A-Za-z._-]+)?$"
)


class OsvCheckError(Exception):
    """OSV scanner could not check a file."""


def _is_valid_version(version: str) -> bool:
    """Return True when a version string looks like a complete, real version.

    Fingerprint rules can match incidental text and forward malformed versions
    — a bare integer like ``"22509"`` (matched from an ``index.html``), a
    ``"."`` (matched from an ``angular.io`` URL) or a pseudo-tag such as
    ``"RELEASE"``/``"latest"``. Such strings are not versions and must not be
    resolved against the OSV API, whose version-range matching would otherwise
    report a CVE the installation does not carry (e.g. ``angular@22509``
    matching CVE-2022-25844's ``>= 1.7.0`` range).

    Args:
        version: The version string carried by a fingerprint message.

    Returns:
        True when the version has the shape of a real version, False otherwise.
    """
    return FINGERPRINT_VERSION_PATTERN.fullmatch(version) is not None


def _should_exclude_path(
    path: str | None, exclude_path_regexes: list[str] | None
) -> bool:
    """Report whether a file path matches one of the exclusion regex patterns.

    Args:
        path: The file path reported in the message, or None.
        exclude_path_regexes: List of regex patterns to match against the path.

    Returns:
        True if the path matches at least one pattern and should be skipped,
        False otherwise.
    """
    if path is None or exclude_path_regexes is None or len(exclude_path_regexes) == 0:
        return False
    for pattern in exclude_path_regexes:
        try:
            matched = re.search(pattern, path)
        except re.error as e:
            logger.warning("Invalid exclude_path_regexes regex %r: %s", pattern, e)
            continue
        if matched is not None:
            logger.info(
                "Skipping file %s: path matches exclude pattern %r.", path, pattern
            )
            return True
    return False


def _compile_scope_urls_regex(scope_urls_regex: str | None) -> re.Pattern[str] | None:
    """Compile the scope regex once, when the agent starts.

    Args:
        scope_urls_regex: The scope regex, or None or "" for no filtering.

    Returns:
        The compiled regex, None without a scope regex, or a regex matching nothing when the scope regex is invalid,
        so an invalid scope puts every link out of scope and is only logged once.
    """
    if scope_urls_regex is None or scope_urls_regex == "":
        return None
    try:
        return re.compile(scope_urls_regex)
    except re.error as e:
        logger.error(
            "Invalid scope_urls_regex %s: %s. No link will be scanned.",
            scope_urls_regex,
            e,
        )
        return re.compile(r"(?!)")


def _strip_url_userinfo(url: str) -> str:
    """Drop the `user:password@` part of a URL so the scope regex is matched against the host that is reached.

    Args:
        url: The URL of a link message.

    Returns:
        The URL without userinfo, or the URL unchanged when it has none or cannot be parsed.
    """
    try:
        parsed_url = parse.urlsplit(url)
        host = parsed_url.hostname
        port = parsed_url.port
    except ValueError:
        return url
    if "@" not in parsed_url.netloc or host is None:
        return url
    if ":" in host:
        host = f"[{host}]"
    netloc = host if port is None else f"{host}:{port}"
    return parse.urlunsplit(parsed_url._replace(netloc=netloc))


def _get_content_url(message: m.Message) -> bytes | None:
    url = message.data.get("url")
    if url is None:
        return None
    parsed_url = parse.urlparse(url)
    filename = os.path.basename(parsed_url.path)
    if filename.lower() in _SUPPORTED_FILE_NAMES_LOWER:
        logger.debug("Found matching path %s", url)
        response = requests.get(url, timeout=60)
        logger.debug("Collected response %s", response.text)
        return response.text.encode()
    return None


def _get_content(message: m.Message) -> bytes | None:
    """Get the content of the file from the message.
    Args:
        message: The message containing the file content.
    Returns:
        The content of the file.
    """
    content = message.data.get("content")
    if content is not None:
        casted_content = typing.cast(bytes, content)
        return casted_content
    content_url = message.data.get("content_url")
    if content_url is not None:
        return requests.get(content_url, timeout=60).content
    content_url = _get_content_url(message)
    if content_url is not None:
        return content_url
    return None


def _get_path(message: m.Message) -> str | None:
    """Get the file name to rely on for the scan, None when the message carries none.

    The runtime injects url based file assets with an empty path, it must be handled like a
    missing path and not like an unsupported dependency file.
    """
    path: str | None = message.data.get("path")
    if path is not None and path.strip() != "":
        return path
    url: str | None = message.data.get("url")
    if url is not None:
        filename = os.path.basename(parse.urlparse(url).path)
        if filename != "":
            return filename
    content_url: str | None = message.data.get("content_url")
    if content_url is not None:
        filename = os.path.basename(parse.urlparse(content_url).path)
        # The content url is opaque most of the time, only rely on it when it holds a known
        # dependency file name, otherwise fall back to brute forcing every supported format.
        if _matched_supported_file_name(filename) is not None:
            return filename
    return None


def _construct_commands(file_path: str) -> list[list[str]]:
    """Constructs OSV command, for both lockfile and sbomfile."""
    return [
        [
            "/usr/local/bin/osv-scanner",
            "--format",
            "json",
            "--lockfile",
            file_path,
        ],
        [
            "/usr/local/bin/osv-scanner",
            "--format",
            "json",
            "--sbom",
            file_path,
        ],
    ]


def _run_osv(path: str, content: bytes) -> str | None:
    """Perform the osv scan with two flags with --sbom and --lockfile,  letting OSV validate the file
     instead of guessing the file format.
    Args:
        path: The file path.
        content: Scanned file content

    Returns:
        The results of the first command that has some, None when the file was checked and has none.

    Raises:
        OsvCheckError: No command could check the file, its message holds the reason of each command.
    """
    patched_path, patched_content = hotpatch.hotpatch(path, content)
    decoded_content = patched_content.decode("utf-8", errors="ignore")
    file_name = pathlib.Path(patched_path)
    file_name.write_text(decoded_content, encoding="utf-8")
    is_checked = False
    failures: list[str] = []
    for command in _construct_commands(file_name.name):
        logger.debug("Running command %s", command)
        try:
            output = _run_command(command)
        except OsvCheckError as e:
            logger.debug("Command %s could not check the file: %s", command, e)
            failures.append(f"{command[-2]}: {e}")
            continue
        is_checked = True
        logger.debug("Output: %s", output)
        if output is not None:
            return output
    if is_checked is False:
        raise OsvCheckError(f"No command could check {path}: {'; '.join(failures)}")
    return None


def _run_osv_directory(original_path: str, content: bytes) -> str | None:
    """Perform OSV scan on a directory (for Go projects) to preserve context.

    Args:
        original_path: Original file path (e.g., "/workspace/go.mod")
        content: File content as bytes

    Returns:
        OSV scan results as JSON string, or None if scan fails
    """
    try:
        original_path_obj = pathlib.Path(original_path)
        module_dir = original_path_obj.parent.resolve()

        # Write file to module directory
        _, patched_content = hotpatch.hotpatch(original_path_obj.name, content)
        file_path = module_dir / original_path_obj.name
        file_path.write_text(
            patched_content.decode("utf-8", errors="ignore"), encoding="utf-8"
        )

        # Scan directory instead of just the file
        command = ["/usr/local/bin/osv-scanner", "--format", "json", str(module_dir)]
        output = subprocess.run(
            command, cwd=module_dir, capture_output=True, text=True, check=False
        )

        if _is_valid_osv_result(output.stdout):
            return output.stdout
        return None
    except (OSError, UnicodeDecodeError, ValueError):
        logger.exception("Error during directory scan")
        return None


def _run_osv_existing_directory(existing_path: str) -> str | None:
    """Perform OSV scan on the parent directory of a Go file already on disk.

    Used for repository assets where files are mounted read-only; no writing needed.
    """
    try:
        module_dir = pathlib.Path(existing_path).parent.resolve()
        command = ["/usr/local/bin/osv-scanner", "--format", "json", str(module_dir)]
        output = subprocess.run(
            command, cwd=module_dir, capture_output=True, text=True, check=False
        )
        if _is_valid_osv_result(output.stdout) is True:
            return output.stdout
        return None
    except (OSError, UnicodeDecodeError, ValueError):
        logger.exception("Error during existing directory scan")
        return None


def _matched_supported_file_name(path: str | None) -> str | None:
    """Return the canonical supported dependency file name matching the path basename.

    Args:
        path: The file path provided in the message.

    Returns:
        The canonical name from SUPPORTED_OSV_FILE_NAMES when the basename matches
        (case-insensitive), otherwise None.
    """
    if path is None:
        return None
    basename = os.path.basename(path).lower()
    return _SUPPORTED_FILE_NAMES_LOWER.get(basename)


def _get_file_type(content: bytes, path: str | None) -> str:
    if path is None:
        mime = magic.from_buffer(content, mime=True)
        file_type = mimetypes.guess_extension(mime)
        return str(file_type)
    else:
        file_split = os.path.splitext(path)[1]
        # Check the result hase the base name and the file extension
        if len(file_split) < 2:
            return _get_file_type(content, None)
        return file_split


def _npm_package_name(display_name: str) -> str:
    """Return the npm package name of a web library display name, e.g. `Moment.js` -> `moment`."""
    name = display_name.strip().lower()
    override = NPM_PACKAGE_NAME_OVERRIDES.get(name)
    if override is not None:
        return override
    name = name.removesuffix(".js")
    return "-".join(name.split())


def _service_location(message: m.Message) -> str | None:
    """Return the `host:port` a service library fingerprint was found on, so each asset gets its own finding."""
    if message.selector == DOMAIN_NAME_SERVICE_LIBRARY_SELECTOR:
        host = message.data.get("name")
    else:
        host = message.data.get("host")
    if host is None:
        return None
    port = message.data.get("port")
    if port is None:
        return str(host)
    if message.selector == IPV6_SERVICE_LIBRARY_SELECTOR:
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def _service_asset(
    message: m.Message,
) -> domain_name.DomainName | ipv4.IPv4 | ipv6.IPv6 | None:
    """Return the domain name or IP asset that a service library fingerprint was found on."""
    if message.selector == DOMAIN_NAME_SERVICE_LIBRARY_SELECTOR:
        name = message.data.get("name")
        if name is None:
            return None
        return domain_name.DomainName(name=str(name))

    host = message.data.get("host")
    if host is None:
        return None
    mask = message.data.get("mask")
    if message.selector == IPV4_SERVICE_LIBRARY_SELECTOR:
        return ipv4.IPv4(host=str(host), version=4, mask=mask)
    return ipv6.IPv6(host=str(host), version=6, mask=mask)


def _prepare_vulnerability_location(
    message: m.Message,
    path: str | None = None,
) -> vuln_mixin.VulnerabilityLocation | None:
    """
    Prepare the vulnerability location based on the message data.

    Args:
        message: The message containing the data to prepare the vulnerability location.

    Returns:
        VulnerabilityLocation if asset is found, None otherwise.
    """
    asset: (
        domain_name.DomainName
        | ipv4.IPv4
        | ipv6.IPv6
        | ios_store.IOSStore
        | android_store.AndroidStore
        | repository_asset.Repository
        | repository_archive_asset.RepositoryArchive
        | None
    ) = None
    metadata = []
    if message.selector == REPOSITORY_SELECTOR:
        asset = repository_asset.Repository(
            repository_url=str(message.data.get("repository_url") or ""),
            commit_hash=str(message.data.get("commit_hash") or ""),
            provider=str(message.data.get("provider") or "GIT"),
        )
        if path is not None:
            metadata.append(
                vuln_mixin.VulnerabilityLocationMetadata(
                    metadata_type=vuln_mixin.MetadataType.FILE_PATH,
                    value=path,
                )
            )

    elif message.selector == REPOSITORY_ARCHIVE_SELECTOR:
        content_url = message.data.get("content_url")
        if content_url is not None:
            asset = repository_archive_asset.RepositoryArchive(
                content_url=str(content_url)
            )
        if path is not None:
            metadata.append(
                vuln_mixin.VulnerabilityLocationMetadata(
                    metadata_type=vuln_mixin.MetadataType.FILE_PATH,
                    value=path,
                )
            )

    elif message.selector == "v3.asset.link":
        url = message.data.get("url")
        url_netloc = parse.urlparse(url).netloc
        asset = domain_name.DomainName(name=str(url_netloc))
        if url is not None:
            metadata.append(
                vuln_mixin.VulnerabilityLocationMetadata(
                    metadata_type=vuln_mixin.MetadataType.URL,
                    value=url,
                )
            )

    elif message.selector in SERVICE_LIBRARY_SELECTORS:
        asset = _service_asset(message)
        port = message.data.get("port")
        if port is not None:
            metadata.append(
                vuln_mixin.VulnerabilityLocationMetadata(
                    metadata_type=vuln_mixin.MetadataType.PORT,
                    value=str(port),
                )
            )

    elif message.selector.startswith("v3.fingerprint.file"):
        package_name = message.data.get("package_name")
        bundle_id = message.data.get("bundle_id")
        if bundle_id is not None:
            asset = ios_store.IOSStore(bundle_id=bundle_id)
        elif package_name is not None:
            asset = android_store.AndroidStore(package_name=package_name)
        metadata.append(
            vuln_mixin.VulnerabilityLocationMetadata(
                metadata_type=vuln_mixin.MetadataType.FILE_PATH,
                value=path or message.data.get("path") or "",
            )
        )
    else:
        package_name = message.data.get("android_metadata", {}).get("package_name")
        bundle_id = message.data.get("ios_metadata", {}).get("bundle_id")
        if bundle_id is not None:
            asset = ios_store.IOSStore(bundle_id=bundle_id)
        elif package_name is not None:
            asset = android_store.AndroidStore(package_name=package_name)
        metadata.append(
            vuln_mixin.VulnerabilityLocationMetadata(
                metadata_type=vuln_mixin.MetadataType.FILE_PATH,
                value=path or message.data.get("path") or "",
            )
        )

    if asset is None:
        return None

    return vuln_mixin.VulnerabilityLocation(
        asset=asset,
        metadata=metadata,
    )


class OSVAgent(
    agent.Agent,
    agent_report_vulnerability_mixin.AgentReportVulnMixin,
):
    """OSV agent."""

    def __init__(
        self,
        agent_definition: agent_definitions.AgentDefinition,
        agent_settings: runtime_definitions.AgentSettings,
    ) -> None:
        super().__init__(agent_definition, agent_settings)
        self.api_key = self.args.get("nvd_api_key", None)
        self._scope_urls_pattern = _compile_scope_urls_regex(
            self.args.get("scope_urls_regex")
        )
        self._osv_api_results: collections.OrderedDict[
            tuple[str, str, str | None], dict[str, typing.Any]
        ] = collections.OrderedDict()

    def _query_osv_api(
        self, package_name: str, version: str, ecosystem: str | None
    ) -> dict[str, typing.Any] | None:
        """Query the OSV API, reusing the latest answers for the same package, version and ecosystem."""
        key = (package_name, version, ecosystem)
        cached = self._osv_api_results.get(key)
        if cached is not None:
            self._osv_api_results.move_to_end(key)
            return cached
        try:
            result = osv_service_api.query_osv_api(
                package_name=package_name, version=version, ecosystem=ecosystem
            )
        except requests.RequestException as e:
            logger.warning(
                "OSV API query for %s@%s failed: %s", package_name, version, e
            )
            return None
        if result is None:
            return None
        self._osv_api_results[key] = result
        if len(self._osv_api_results) > OSV_API_CACHE_MAX_SIZE:
            self._osv_api_results.popitem(last=False)
        return result

    def _query_alpine_branches(
        self, package_name: str, version: str
    ) -> tuple[dict[str, typing.Any] | None, list[str]]:
        """Query every Alpine release the package can come from, or every supported release when it fits none.

        OSV only answers Alpine queries scoped to a release (`Alpine:v3.20`), and an apk carries no release: the
        fitting releases are found from the package indexes the releases publish. Advisories are deduplicated by id.

        Returns:
            The advisories, None when no queried release answered, and the ecosystems of the fitting releases, empty
            when the package fits no release.
        """
        releases = alpine_release.find_releases(
            package_name,
            version,
            [ecosystem.split(":", 1)[1] for ecosystem in ALPINE_BRANCH_ECOSYSTEMS],
        )
        release_ecosystems = [f"Alpine:{release}" for release in releases]
        if len(release_ecosystems) > 0:
            branch_ecosystems = release_ecosystems
        else:
            branch_ecosystems = ALPINE_BRANCH_ECOSYSTEMS
        vulnerabilities: dict[str, dict[str, typing.Any]] = {}
        answered = False
        for branch_ecosystem in branch_ecosystems:
            result = self._query_osv_api(
                package_name=package_name,
                version=version,
                ecosystem=branch_ecosystem,
            )
            if result is None:
                continue
            answered = True
            for vulnerability in result.get("vulns", []):
                vulnerabilities[str(vulnerability.get("id"))] = vulnerability
        if answered is False:
            return None, release_ecosystems
        return {"vulns": list(vulnerabilities.values())}, release_ecosystems

    def _is_link_in_scope(self, message: m.Message) -> bool:
        """Check whether the URL of a link message matches the scope regex, without its `user:password@` part.

        Only links are URL based: other assets are always in scope, as is every link without a scope regex.
        """
        if (
            self._scope_urls_pattern is None
            or message.selector.startswith("v3.asset.link") is False
        ):
            return True
        url = _strip_url_userinfo(str(message.data.get("url", "")))
        if self._scope_urls_pattern.match(url) is not None:
            return True
        logger.debug(
            "Link %s is not in scope %s", url, self._scope_urls_pattern.pattern
        )
        return False

    def process(self, message: m.Message) -> None:
        """Process messages of type v3.asset.file and scan dependencies against vulnerabilities.
        Once the scan is completed, it emits messages of type : `v3.report.vulnerability`
        """
        logger.info("processing message of selector : %s", message.selector)
        if message.selector.startswith("v3.asset") is True:
            self._process_asset(message)

        elif (
            message.selector.startswith("v3.fingerprint.file") is True
            or message.selector in SERVICE_LIBRARY_SELECTORS
        ):
            self._process_fingerprint_library(message)

    def _emit_vulnerabilities(
        self,
        output: list[osv_output_handler.VulnData],
        vulnerability_location: vuln_mixin.VulnerabilityLocation | None,
        path: str | None = None,
    ) -> None:
        """Report the CVE findings of the scan output."""
        self._report_vulnerabilities(
            osv_output_handler.construct_vuln(output, path), vulnerability_location
        )

    def _emit_end_of_life(self, message: m.Message, content: bytes) -> None:
        """Report the SBOM components whose release is past its end of life."""
        findings = end_of_life.find_end_of_life(
            sbom.extract_package_urls(content),
            on=datetime.datetime.now(tz=datetime.UTC).date(),
        )
        if len(findings) == 0:
            return
        self._report_vulnerabilities(
            osv_output_handler.build_end_of_life_vuln(findings),
            _prepare_vulnerability_location(message),
        )

    def _report_vulnerabilities(
        self,
        vulnz: Iterable[osv_output_handler.Vulnerability],
        vulnerability_location: vuln_mixin.VulnerabilityLocation | None,
    ) -> None:
        """Report the vulnerabilities at the location."""
        for vuln in vulnz:
            self.report_vulnerability(
                entry=vuln.entry,
                technical_detail=vuln.technical_detail,
                dna=vuln.dna,
                risk_rating=vuln.risk_rating,
                vulnerability_location=vulnerability_location,
            )

    def _process_repository_asset(self, message: m.Message) -> None:
        """Process message of type v3.asset.repository by scanning the shared /code volume."""
        repository_url: str | None = message.data.get("repository_url")
        commit_hash: str | None = message.data.get("commit_hash")
        logger.info(
            "Processing repository asset with url `%s` and commit `%s`.",
            repository_url,
            commit_hash,
        )

        if (
            repository_url is not None
            and repository_url != ""
            and commit_hash is not None
            and commit_hash != ""
        ):
            try:
                asset_directory = utils.construct_repository_asset_directory_name(
                    repository_url, commit_hash
                )
            except ValueError as e:
                logger.error("Invalid repository asset metadata: %s", e)
                return
        else:
            logger.error(
                "Repository asset is missing repository_url or commit_hash; "
                "refusing to scan.",
            )
            return

        self._scan_repository_code(message, asset_directory)

    def _process_repository_archive_asset(self, message: m.Message) -> None:
        """Process message of type v3.asset.file.repository_archive by scanning the shared /code volume.

        The archive carries no repository URL, commit hash nor provider, it is identified by its content URL.
        """
        content_url: str | None = message.data.get("content_url")
        logger.info(
            "Processing repository archive asset with content_url `%s`.",
            content_url,
        )

        if content_url is not None and content_url != "":
            try:
                asset_directory = (
                    utils.construct_repository_archive_asset_directory_name(content_url)
                )
            except ValueError as e:
                logger.error("Invalid repository archive content_url: %s", e)
                return
        else:
            logger.error(
                "Repository archive asset is missing content_url; refusing to scan.",
            )
            return

        self._scan_repository_code(message, asset_directory)

    def _scan_repository_code(self, message: m.Message, asset_directory: str) -> None:
        """Scan the source code extracted to the shared /code volume, the content carried by the message is never read."""
        logger.info("Resolved repository asset directory `%s`.", asset_directory)
        if ASSET_DIRECTORY_PATTERN.fullmatch(asset_directory) is None:
            logger.error(
                "Refusing to scan invalid repository asset directory `%s`.",
                asset_directory,
            )
            return

        assets_code_path: str = os.path.normpath(ASSETS_CODE_PATH)
        unresolved_repository_code_path: str = os.path.normpath(
            os.path.join(ASSETS_CODE_PATH, asset_directory)
        )
        if (
            os.path.commonpath([assets_code_path, unresolved_repository_code_path])
            != assets_code_path
        ):
            logger.error(
                "Refusing to scan repository asset directory outside `%s`: `%s`.",
                ASSETS_CODE_PATH,
                asset_directory,
            )
            return

        repository_code_path: str = os.path.realpath(unresolved_repository_code_path)
        real_assets_code_path: str = os.path.realpath(assets_code_path)
        if (
            repository_code_path == real_assets_code_path
            or os.path.commonpath([real_assets_code_path, repository_code_path])
            != real_assets_code_path
        ):
            logger.error(
                "Refusing to scan repository asset directory outside `%s`: `%s`.",
                ASSETS_CODE_PATH,
                asset_directory,
            )
            return

        repository_path = pathlib.Path(repository_code_path)
        if repository_path.is_dir() is False:
            logger.error(
                "Repository path %s is not available. Ensure shared volume is mounted.",
                repository_code_path,
            )
            return

        found_supported_file = False

        for root, dirs, files in os.walk(repository_path, topdown=True):
            dirs[:] = [d for d in dirs if d.lower() not in REPOSITORY_DIR_BLACKLIST]

            for file_name in files:
                if file_name.lower() not in _SUPPORTED_FILE_NAMES_LOWER:
                    continue

                found_supported_file = True
                file_path = pathlib.Path(root) / file_name
                relative_path = str(file_path.relative_to(repository_path))

                if file_path.name.lower() in ("go.mod", "go.sum"):
                    scan_results = _run_osv_existing_directory(str(file_path))
                else:
                    try:
                        content = file_path.read_bytes()
                    except OSError as error:
                        logger.warning(
                            "Failed to read repository file %s: %s", file_path, error
                        )
                        continue
                    try:
                        scan_results = _run_osv(file_path.name, content)
                    except OsvCheckError as e:
                        logger.warning("Could not check %s: %s", file_path, e)
                        continue

                if scan_results is None:
                    continue

                parsed_output = osv_output_handler.parse_osv_output(
                    scan_results, self.api_key
                )
                if len(parsed_output) == 0:
                    continue

                vulnerability_location = _prepare_vulnerability_location(
                    message,
                    path=relative_path,
                )
                self._emit_vulnerabilities(
                    output=parsed_output,
                    vulnerability_location=vulnerability_location,
                    path=relative_path,
                )

        if found_supported_file is False:
            logger.info(
                "No supported dependency files found in %s", repository_code_path
            )

    def _process_asset(self, message: m.Message) -> None:
        """Dispatch the asset message to the handler of its type."""
        if message.selector == REPOSITORY_SELECTOR:
            self._process_repository_asset(message)
        elif message.selector == REPOSITORY_ARCHIVE_SELECTOR:
            self._process_repository_archive_asset(message)
        else:
            self._process_file_asset(message)

    def _process_file_asset(self, message: m.Message) -> None:
        """Process message of type v3.asset.file or v3.asset.link.

        A file without a name is scanned under each supported name until one reports vulnerabilities. An empty
        result does not end the search: OSV scanner reads some formats under the name of another one and finds
        no package in them.
        """
        if self._is_link_in_scope(message) is False:
            return
        path = _get_path(message)
        if _should_exclude_path(path, self.args.get("exclude_path_regexes")) is True:
            return
        content = _get_content(message)
        if content is None or content == b"":
            logger.warning("Message file content is empty.")
            return
        file_type = _get_file_type(content, path)
        logger.debug("Analyzing file `%s` with type `%s`.", path, file_type)

        if file_type in FILE_TYPE_BLACKLIST:
            logger.debug("File type is blacklisted.")
            return

        # Special handling for Go module files to preserve directory context
        if path is not None and path.endswith(("go.mod", "go.sum")) is True:
            scan_results = _run_osv_directory(path, content)
            if scan_results is not None:
                parsed_output = osv_output_handler.parse_osv_output(
                    scan_results, self.api_key
                )
                if len(parsed_output) > 0:
                    vulnerability_location = _prepare_vulnerability_location(message)
                    self._emit_vulnerabilities(
                        output=parsed_output,
                        vulnerability_location=vulnerability_location,
                    )
            return

        is_sbom = False
        matched_file_name = _matched_supported_file_name(path)
        if matched_file_name is not None:
            # The message carries a known dependency file name, scan only that format.
            candidate_file_names = [matched_file_name]
        elif (sbom_file_name := sbom.detect_file_name(content)) is not None:
            candidate_file_names = [sbom_file_name]
            content = sbom.strip_byte_order_mark(content)
            is_sbom = True
        elif path is None:
            # No file name to rely on, fall back to brute-forcing every format and let OSV
            # validate the content instead of guessing the format here.
            candidate_file_names = SUPPORTED_OSV_FILE_NAMES
        else:
            # A file name is present but is not a supported dependency file, skip it.
            logger.info("File `%s` is not a supported dependency file, skipping.", path)
            return

        for file_name in candidate_file_names:
            try:
                scan_results = _run_osv(file_name, content)
            except OsvCheckError as e:
                logger.warning("Could not check the file: %s", e)
                if is_sbom is True:
                    self._report_failed_sbom_check()
                continue
            if scan_results is not None:
                logger.info(
                    "Found valid name for file: %s in path: %s", file_name, path
                )
                parsed_output = osv_output_handler.parse_osv_output(
                    scan_results, self.api_key
                )
                if len(parsed_output) > 0:
                    vulnerability_location = _prepare_vulnerability_location(message)
                    self._emit_vulnerabilities(
                        output=parsed_output,
                        vulnerability_location=vulnerability_location,
                    )
                    break

        if is_sbom is True:
            self._emit_end_of_life(message, content)

    def _report_failed_sbom_check(self) -> None:
        """Record on the scan that the SBOM could not be checked, when the reporting engine arguments are set."""
        url = self.args.get("api_reporting_engine_base_url")
        api_key = self.args.get("reporting_engine_api_key")
        scan_id = self.args.get("reference_scan_id")
        if url is None or api_key is None or scan_id is None:
            logger.warning(
                "The SBOM could not be checked and the reporting engine arguments are missing."
            )
            return
        reporting_engine_api.report_failed_sbom_check(
            url=str(url), api_key=str(api_key), scan_id=int(scan_id)
        )

    def _process_fingerprint_library(self, message: m.Message) -> None:
        """Process a file or service library fingerprint."""
        package_name = message.data.get("library_name")
        package_version = message.data.get("library_version")
        package_type = message.data.get("library_type")
        path = message.data.get("path")
        if message.selector in SERVICE_LIBRARY_SELECTORS:
            path = _service_location(message)

        if package_version is None:
            return
        if package_name is None:
            logger.warning("Error: Package name must not be None.")
            return
        if package_type == "ALPINE_PACKAGE":
            is_version = alpine_release.parse_version(str(package_version)) is not None
        else:
            is_version = _is_valid_version(str(package_version))
        if is_version is False:
            logger.warning(
                "Skipping fingerprint for %s: version %r is not a valid version.",
                package_name,
                package_version,
            )
            return

        ecosystems = OSV_ECOSYSTEM_MAPPING.get(str(package_type), [])
        if message.selector in SERVICE_LIBRARY_SELECTORS and len(ecosystems) == 0:
            # Server software names match unrelated packages when queried without an ecosystem.
            logger.debug(
                "Skipping service fingerprint %s: type %r has no OSV ecosystem.",
                package_name,
                package_type,
            )
            return
        whitelisted_ecosystems = None
        ecosystem = None
        if len(ecosystems) == 1:
            ecosystem = ecosystems[0]
        elif len(ecosystems) > 1:
            whitelisted_ecosystems = ecosystems

        if message.selector in SERVICE_LIBRARY_SELECTORS and ecosystem == "npm":
            package_name = _npm_package_name(str(package_name))
        if ecosystem == "PyPI":
            package_name = osv_output_handler.normalize_pypi_name(str(package_name))

        queried_ecosystems = [ecosystem] if ecosystem is not None else None
        if package_type == "ALPINE_PACKAGE":
            api_result, release_ecosystems = self._query_alpine_branches(
                package_name, package_version
            )
            whitelisted_ecosystems = ecosystems
            queried_ecosystems = (
                release_ecosystems if len(release_ecosystems) > 0 else None
            )
        else:
            api_result = self._query_osv_api(
                package_name=package_name,
                version=package_version,
                ecosystem=ecosystem,
            )

            lowercase_name = package_name.lower()
            if (
                api_result is None or api_result == {}
            ) and lowercase_name != package_name:
                api_result = self._query_osv_api(
                    package_name=lowercase_name,
                    version=package_version,
                    ecosystem=ecosystem,
                )

        if api_result is None or api_result == {}:
            return

        parsed_osv_output = osv_output_handler.parse_vulnerabilities_osv_api(
            output=api_result,
            package_name=package_name,
            package_version=package_version,
            api_key=self.api_key,
            whitelisted_ecosystems=whitelisted_ecosystems,
            ecosystems=queried_ecosystems,
        )
        if parsed_osv_output is None:
            return

        if len(parsed_osv_output) == 0:
            return
        vulnerability_location = _prepare_vulnerability_location(message)
        self._emit_vulnerabilities(
            output=parsed_osv_output,
            path=path,
            vulnerability_location=vulnerability_location,
        )


def _is_valid_osv_result(results: str | None) -> bool:
    """Check if the results are valid."""
    if results is None or results == "":
        return False

    try:
        parsed = json.loads(results)
        if isinstance(parsed, dict) is False:
            return False
        results_list = parsed.get("results")
        if isinstance(results_list, list) is False or len(results_list) == 0:
            return False
    except json.JSONDecodeError:
        return False

    return True


def _run_command(command: list[str] | str) -> str | None:
    """Run OSV command on the provided file
    Args:
        command to run

    Returns:
        The output of the command when it has results, None when the file was checked and has none.

    Raises:
        OsvCheckError: The command did not run to its end or OSV scanner could not check the file.
    """
    try:
        output = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
            timeout=OSV_COMMAND_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.CalledProcessError, UnicodeDecodeError) as e:
        logger.error(
            "An error occurred while running the command. Error message: %s", e
        )
        raise OsvCheckError(str(e)) from e
    except subprocess.TimeoutExpired as e:
        logger.warning("Timeout occurred while running command")
        raise OsvCheckError(str(e)) from e
    results = output.stdout
    if _is_valid_osv_result(results) is False:
        if output.returncode not in OSV_CHECKED_EXIT_CODES:
            raise OsvCheckError(
                f"OSV scanner exited with code {output.returncode}: {output.stderr.strip()}"
            )
        logger.debug("OSV scan returned no results for command %s", command)
        return None
    return results


if __name__ == "__main__":
    logger.info("starting agent ...")
    OSVAgent.main()
