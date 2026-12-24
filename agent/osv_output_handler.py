"""OSV Wrapper responsible for dealing with the agent output and constructing its information."""

import dataclasses
import json
import logging
import pathlib
import re
from collections.abc import Callable, Iterator
from typing import Any, Protocol

import cvss
import semver
from ostorlab.agent.kb import kb
from ostorlab.agent.mixins import agent_report_vulnerability_mixin
from packaging import version as packaging_version

from agent import alpine_release, cve_service_api, distribution_version, end_of_life

CVE_MITRE_URL = "https://cve.mitre.org/cgi-bin/cvename.cgi?name="
RISK_RATING_MAPPING = {
    "POTENTIALLY": agent_report_vulnerability_mixin.RiskRating.POTENTIALLY,
    "LOW": agent_report_vulnerability_mixin.RiskRating.LOW,
    "MEDIUM": agent_report_vulnerability_mixin.RiskRating.MEDIUM,
    "HIGH": agent_report_vulnerability_mixin.RiskRating.HIGH,
}
CVE_PATTERN = r".*/(CVE-[0-9]+-[0-9]+)"

RISK_RATINGS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "POTENTIALLY"]

RISK_PRIORITY_LEVELS = {
    "CRITICAL": 1,
    "HIGH": 2,
    "MEDIUM": 3,
    "LOW": 4,
    "POTENTIALLY": 5,
}

MAX_SHOWN_CVES = 10
MAX_NVD_LOOKUPS_PER_LIBRARY = 20
MAX_SHOWN_COMPONENTS = 20
END_OF_LIFE_URL = "https://endoflife.date/"

logger = logging.getLogger(__name__)


@dataclasses.dataclass
class Vulnerability:
    """Vulnerability dataclass to pass to the emit method."""

    entry: kb.Entry
    dna: str
    technical_detail: str
    risk_rating: agent_report_vulnerability_mixin.RiskRating


@dataclasses.dataclass
class VulnData:
    package_name: str | None
    package_version: str | None
    risk: str
    description: str
    summary: str
    fixed_version: str | None
    cvss_v3_vector: str | None
    references: list[dict[str, str]]
    cves: list[str]
    file_type: str | None = None
    file_name: str | None = None


def read_output_file_as_dict(output_file_path: str) -> dict[str, Any]:
    """Read the OSV scanner output from json file and return dict
    Args:
        output_file_path: the OSV scanner output file
    returns:
        Dict representation of the json object
    """
    with open(output_file_path, "r", encoding="utf-8") as of:
        data: dict[str, Any] = json.load(of)

    return data


def build_references(references: list[dict[str, str]]) -> dict[str, str]:
    """Build references from the OSV output
    Args:
        references: references from OSV output
    Returns:
        references list as object with name, url as key-value.
    """
    references_list = {}
    for reference in references:
        references_list[reference.get("url", "")] = reference.get("url", "")
    return references_list


def parse_osv_output(output: str, api_key: str | None = None) -> list[VulnData]:
    """Parses JSON generated OSV results and yield vulnerability entries.
    Args:
        output: OSV json output file path.
    Yields:
        Vulnerability entry.
    """

    data = json.loads(output, strict=False)
    if data.get("results") is None:
        logger.info("Osv returns null result.")
        return []

    results: dict[Any, Any] = data.get("results", [])
    parsed_vulns = []
    for result in results:
        packages = result.get("packages", [{}])
        file_type = result.get("source", {}).get("type", "")
        file_name = pathlib.Path(result.get("source", {}).get("path", "")).name
        for package in packages:
            parsed_vulns.extend(
                parse_vulnerabilities_osv_binary(
                    output=package,
                    api_key=api_key,
                    file_type=file_type,
                    file_name=file_name,
                )
            )

    return parsed_vulns


def parse_vulnerabilities_osv_binary(
    output: dict[str, Any],
    api_key: str | None = None,
    file_type: str | None = None,
    file_name: str | None = None,
) -> list[VulnData]:
    """Parse the OSV binary response to extract vulnerabilities.
    Args:
        output: The API response json.
        api_key: The NVD API key.
        file_type: The package file type.
        file_name: The package file name.
    Returns:
        Parsed output.
    """
    try:
        vulnerabilities = output.get("vulns") or output.get("vulnerabilities") or []
        if len(vulnerabilities) == 0:
            return []

        package_name = output.get("package", {}).get("name")
        package_version = output.get("package", {}).get("version")
        cves: list[str] = []
        description_blocks: list[str] = []
        fixed_versions: list[str] = []
        has_unfixed_covering_interval = False
        references: list[dict[str, str]] = []
        reference_urls: set[str] = set()
        highest_risk_priority = len(RISK_PRIORITY_LEVELS) + 1
        highest_risk = "POTENTIALLY"
        highest_risk_summary = ""
        highest_risk_cvss_v3_vector = ""

        for vulnerability in vulnerabilities:
            filtered_cves = _extract_cves(vulnerability)
            severity = vulnerability.get("database_specific", {}).get("severity")
            risk = _vuln_risk_rating(risk=severity, cves=filtered_cves, api_key=api_key)
            vulnerability_fixed_versions, has_unfixed_interval = _get_fixed_versions(
                vulnerability.get("affected"), package_name, package_version
            )
            fixed_versions.extend(vulnerability_fixed_versions)
            has_unfixed_covering_interval = (
                has_unfixed_covering_interval or has_unfixed_interval
            )
            risk_priority = RISK_PRIORITY_LEVELS.get(
                risk.upper(), RISK_PRIORITY_LEVELS["POTENTIALLY"]
            )
            if risk_priority < highest_risk_priority:
                highest_risk_priority = risk_priority
                highest_risk = (
                    risk.upper()
                    if risk.upper() in RISK_PRIORITY_LEVELS
                    else "POTENTIALLY"
                )
                highest_risk_summary = vulnerability.get("summary", "")
                highest_risk_cvss_v3_vector = _get_cvss_v3_vector(
                    vulnerability.get("severity")
                )

            new_cves = []
            for cve in filtered_cves:
                if cve not in cves:
                    cves.append(cve)
                    new_cves.append(cve)
            if len(new_cves) > 0:
                cve_description = _aggregate_cves(
                    cve_ids=new_cves, api_key=api_key
                ).strip()
                if cve_description != "":
                    description_blocks.append(cve_description)
            elif len(filtered_cves) == 0:
                advisory_id = vulnerability.get("id", "")
                advisory_details = vulnerability.get("details", "")
                if advisory_id != "" or advisory_details != "":
                    description_blocks.append(
                        f"- {advisory_id} : {advisory_details}".strip()
                    )
            for reference in vulnerability.get("references", []):
                reference_url = reference.get("url", "")
                if reference_url not in reference_urls:
                    references.append(reference)
                    reference_urls.add(reference_url)

        if has_unfixed_covering_interval:
            fixed_version = ""
        else:
            fixed_version = _get_highest_fixed_version(
                fixed_versions, package_name=package_name
            )
        return [
            VulnData(
                package_name=package_name,
                package_version=package_version,
                risk=highest_risk,
                description="\n".join(description_blocks),
                summary=highest_risk_summary,
                fixed_version=fixed_version,
                cvss_v3_vector=highest_risk_cvss_v3_vector,
                references=references,
                cves=cves,
                file_name=file_name,
                file_type=file_type,
            )
        ]

    except json.JSONDecodeError as e:
        logger.error("Error decoding JSON: %s", e)
        return []


def parse_vulnerabilities_osv_api(
    output: dict[str, Any],
    package_name: str,
    package_version: str,
    api_key: str | None = None,
    whitelisted_ecosystems: list[str] | None = None,
    ecosystems: list[str] | None = None,
) -> list[VulnData]:
    """Parse the OSV API response to extract vulnerabilities.

    Args:
        output: The list of vulnerabilities raw from the API response .
        package_name: The package name.
        package_version: The package version.
        api_key: The NVD API key.
        whitelisted_ecosystems: The ecosystems to keep advisories for.
        ecosystems: The ecosystems the queries were scoped to, when they were.

    Returns:
        Parsed output.
    """
    cves_list: list[str] = []
    risks_list: list[str] = []
    vulnerabilities = output.get("vulns", []) or output.get("vulnerabilities", [])
    fixed_versions: list[str] = []
    has_unfixed_covering_interval = False
    references: list[dict[str, Any]] = []
    description = ""
    highest_risk_vuln_info: dict[str, str] = {}
    if len(vulnerabilities) == 0:
        return []

    whitlisted_vulnerabilities = _whitelist_vulnz_from_ecosystems(
        vulnerabilities, whitelisted_ecosystems
    )
    if ecosystems is None and _is_alpine_only(whitelisted_ecosystems) is False:
        whitlisted_vulnerabilities = [
            vulnerability
            for vulnerability in whitlisted_vulnerabilities
            if _is_fixed_upstream(
                vulnerability, package_name, package_version, whitelisted_ecosystems
            )
            is False
        ]
    cve_risks = _get_cve_risks(whitlisted_vulnerabilities, api_key)
    detailed_first = sorted(
        whitlisted_vulnerabilities, key=lambda record: record.get("details", "") == ""
    )
    for vulnerability in detailed_first:
        vulnerability_fixed_versions, has_unfixed_interval = _get_fixed_versions(
            vulnerability.get("affected"),
            package_name,
            package_version=package_version,
            ecosystems=ecosystems,
            whitelisted_ecosystems=whitelisted_ecosystems,
        )
        fixed_versions.extend(vulnerability_fixed_versions)
        has_unfixed_covering_interval = (
            has_unfixed_covering_interval or has_unfixed_interval
        )
        filtered_cves = _extract_cves(vulnerability)

        new_cves = [cve for cve in filtered_cves if cve not in cves_list]
        advisory_id = vulnerability.get("id", "")
        details = vulnerability.get("details", "")
        if len(new_cves) > 0:
            for cve in new_cves:
                description += f"- [{cve}]({CVE_MITRE_URL}{cve}) : "
            description += f"{details}\n"
        elif len(filtered_cves) == 0 and (advisory_id != "" or details != ""):
            description += f"- {advisory_id} : {details}\n"

        risk = _get_record_risk(vulnerability)
        if risk is None:
            risk = calculate_risk_rating(
                [cve_risks[cve] for cve in filtered_cves if cve in cve_risks]
            )
        # Keep the summary and the cvss_v3_vector of the vulnerability with the highest risk rating
        old_risk = RISK_PRIORITY_LEVELS.get(
            highest_risk_vuln_info.get("risk", "POTENTIALLY").upper()
        )
        new_risk = RISK_PRIORITY_LEVELS.get(risk.upper())
        if old_risk is not None and new_risk is not None and old_risk > new_risk:
            highest_risk_vuln_info["risk"] = risk
            highest_risk_vuln_info["cvss_v3_vector"] = _get_cvss_v3_vector(
                vulnerability.get("severity", [])
            )
            highest_risk_vuln_info["summary"] = vulnerability.get("summary", "")

        cves_list.extend(new_cves)
        risks_list.append(risk)
        references.extend(vulnerability.get("references", {}))

    if has_unfixed_covering_interval:
        # A covering interval closes with ``last_affected`` and names no safe
        # version: no endpoint can be recommended for this package.
        fixed_version = ""
    else:
        parse_version = _select_version_parser(whitelisted_ecosystems, ecosystems)
        if parse_version is _parse_version_key:
            fixed_version = _get_highest_fixed_version(fixed_versions, package_name)
        else:
            fixed_version = _get_highest_ordered_version(
                fixed_versions, package_name, parse_version
            )
    return [
        VulnData(
            package_name=package_name,
            package_version=package_version,
            risk=highest_risk_vuln_info.get("risk", "POTENTIALLY"),
            description=description,
            summary=highest_risk_vuln_info.get("summary", ""),
            fixed_version=fixed_version,
            cvss_v3_vector=highest_risk_vuln_info.get("cvss_v3_vector"),
            references=references,
            cves=cves_list,
        )
    ]


def _extract_cves(vulnerability: dict[str, Any]) -> list[str]:
    """Return the CVE identifiers of a record, read from its aliases and its upstream list.

    Distribution records carry their CVE in `upstream` rather than in `aliases`.
    Identifiers are returned in order of appearance, without duplicates.
    """
    cves: list[str] = []
    for field in ("aliases", "upstream"):
        for identifier in vulnerability.get(field) or []:
            if identifier.startswith("CVE-") is True and identifier not in cves:
                cves.append(identifier)
    return cves


def _is_ecosystem_accepted(ecosystem: str | None, accepted: list[str]) -> bool:
    """Whether an affected entry's ecosystem is one of the accepted ecosystems.

    The comparison is on the name before the first `:`, so a versioned
    ecosystem such as `Debian:10` or `Alpine:v3.19` matches `Debian` or `Alpine`.
    """
    if ecosystem is None:
        return False
    return ecosystem.split(":", 1)[0] in accepted or ecosystem in accepted


def _whitelist_vulnz_from_ecosystems(
    vulnerabilities: list[dict[str, Any]],
    whitelisted_ecosystems: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Keep the records that have an affected entry in one of the whitelisted ecosystems."""
    if whitelisted_ecosystems is None or len(whitelisted_ecosystems) == 0:
        return vulnerabilities
    whitelisted = []
    for vuln in vulnerabilities:
        affected_data = vuln.get("affected", [])
        # A record is relevant when ANY of its affected entries names a
        # whitelisted ecosystem: OSV records list one entry per package, and
        # the entry matching the whitelist may not be the first one (reading
        # only ``affected[0]`` drops records whose first entry belongs to
        # another ecosystem).
        for affected in affected_data:
            ecosystem = (affected.get("package") or {}).get("ecosystem")
            if _is_ecosystem_accepted(ecosystem, whitelisted_ecosystems) is True:
                whitelisted.append(vuln)
                break
    return whitelisted


def _parse_release_number(ecosystem: str) -> tuple[int, ...]:
    """The number of a distribution release (`Debian:12`, `Alpine:v3.20`), empty when it names none."""
    return tuple(int(number) for number in re.findall(r"\d+", ecosystem))


def _is_fixed_upstream(
    vulnerability: dict[str, Any],
    package_name: str,
    package_version: str,
    accepted_ecosystems: list[str] | None,
) -> bool:
    """Whether the detected upstream version comes after the fix every distribution release of the record packages.

    OSV compares the detected version with the distribution one as a whole, so an epoch (`1:1.1.4-10`) ranks a fix
    above any upstream version. Here only the upstream releases are compared. The same upstream release does not count
    as fixed, because the distribution revision may carry the patch.

    A release that has no fix only counts when no newer release has one: an old release stays unpatched long after the
    library is fixed.
    """
    version_key = distribution_version.parse_upstream(package_version)
    if version_key is None:
        return False
    fixes: list[tuple[tuple[int, ...], str]] = []
    unfixed_releases: list[tuple[int, ...]] = []
    for affected in vulnerability.get("affected") or []:
        package = affected.get("package") or {}
        entry_ecosystem = package.get("ecosystem")
        if (package.get("name") or "").lower() != package_name.lower():
            continue
        if (
            accepted_ecosystems is not None
            and len(accepted_ecosystems) > 0
            and _is_ecosystem_accepted(entry_ecosystem, accepted_ecosystems) is False
        ):
            continue
        if (
            entry_ecosystem is None
            or _is_distribution_ecosystem(entry_ecosystem) is False
        ):
            return False
        release = _parse_release_number(entry_ecosystem)
        limits = [
            str(event.get("fixed", event.get("last_affected")))
            for ranges_data in affected.get("ranges", [])
            if ranges_data.get("type") != "GIT"
            for event in ranges_data.get("events", [])
            if "fixed" in event or "last_affected" in event
        ]
        if len(limits) == 0:
            unfixed_releases.append(release)
        fixes.extend((release, limit) for limit in limits)
    if len(fixes) == 0:
        return False
    newest_fixed_release = max(release for release, _ in fixes)
    if any(release >= newest_fixed_release for release in unfixed_releases) is True:
        return False
    for _, limit in fixes:
        limit_key = distribution_version.parse_packaged(limit)
        if limit_key is None or version_key <= limit_key:
            return False
    return True


def _get_record_risk(vulnerability: dict[str, Any]) -> str | None:
    """The risk rating an OSV record carries, None when it has no severity.

    The rating of the advisory database comes first, then the CVSS v3 vector, then the CVSS v4 one.
    """
    rating: str | None = vulnerability.get("database_specific", {}).get("severity")
    if rating == "MODERATE":
        return "MEDIUM"
    if rating is not None:
        return rating
    vectors = {
        severity.get("type"): severity.get("score", "")
        for severity in vulnerability.get("severity") or []
    }
    try:
        if "CVSS_V3" in vectors:
            return _convert_cvss_severity(
                cvss.CVSS3(vectors["CVSS_V3"]).severities()[0]
            )
        if "CVSS_V4" in vectors:
            return _convert_cvss_severity(cvss.CVSS4(vectors["CVSS_V4"]).severity)
    except cvss.CVSSError as e:
        logger.warning("Ignoring the CVSS vector of %s: %s", vulnerability.get("id"), e)
    return None


def _convert_cvss_severity(severity: str) -> str:
    """The risk rating of a CVSS severity name."""
    if severity == "None":
        return "POTENTIALLY"
    return severity.upper()


def _get_cve_risks(
    vulnerabilities: list[dict[str, Any]], api_key: str | None = None
) -> dict[str, str]:
    """The risk rating of the CVEs of a library.

    A CVE takes the rating of a record that names it. The NVD is asked only for the CVEs no record rates, up to
    `MAX_NVD_LOOKUPS_PER_LIBRARY` of them, and the others are left out.
    """
    risks: dict[str, str] = {}
    unrated: list[str] = []
    for vulnerability in vulnerabilities:
        record_risk = _get_record_risk(vulnerability)
        for cve in _extract_cves(vulnerability):
            if record_risk is not None:
                risks.setdefault(cve, record_risk)
            elif cve not in unrated:
                unrated.append(cve)
    missing = [cve for cve in unrated if cve not in risks]
    if len(missing) > MAX_NVD_LOOKUPS_PER_LIBRARY:
        logger.warning(
            "Asking the NVD for %d of the %d CVEs without a severity.",
            MAX_NVD_LOOKUPS_PER_LIBRARY,
            len(missing),
        )
    for cve in missing[:MAX_NVD_LOOKUPS_PER_LIBRARY]:
        risks[cve] = cve_service_api.get_cve_data_from_api(cve, api_key).risk
    return risks


def _aggregate_cves(cve_ids: list[str], api_key: str | None = None) -> str:
    """Generate the description for the vulnerability from all the related CVEs."""
    cve_list_details = ""
    for cve_id in cve_ids:
        cve_list_details += f"- [{cve_id}]({CVE_MITRE_URL}{cve_id}) "
        cve_data = cve_service_api.get_cve_data_from_api(cve_id, api_key)
        if cve_data.description is not None and cve_data.description != "":
            cve_list_details += f": {cve_data.description}"
        if cve_data.fixed_version is not None and cve_data.fixed_version != "":
            cve_list_details += (
                f"The issue was fixed in version `{cve_data.fixed_version}`. \n "
            )
    return cve_list_details


def calculate_risk_rating(risk_ratings: list[str]) -> str:
    """Calculate the risk rating of a given cve ids of a vulnerability
    Args:
        risk_ratings: list of risk ratings
    Returns:
        Risk rating of a vulnerability
    """
    risk_ratings = [risk_rating.upper() for risk_rating in risk_ratings]
    sorted_ratings = sorted(
        risk_ratings, key=lambda x: RISK_PRIORITY_LEVELS.get(x, 5), reverse=False
    )

    for rating in sorted_ratings:
        if rating in RISK_PRIORITY_LEVELS:
            return rating
    return "POTENTIALLY"


def _extract_cve_reference_advisory(
    references: list[dict[str, str]],
) -> str | list[str]:
    for reference in references:
        if reference["type"] == "ADVISORY":
            cve_match = re.match(CVE_PATTERN, reference["url"], re.IGNORECASE)
            if cve_match is not None:
                return [cve_match.group(1)]
    return ""


def _parse_version_key(version: str) -> semver.Version | None:
    """The semver key of a version string, or None when it is not semver.

    Distros and some ecosystems use version formats semver cannot parse
    (``3.1.1-2+deb9u2``); a None key means "cannot compare", never "lower".
    """
    try:
        return semver.Version.parse(version)
    except ValueError:
        return None


# Ecosystems the OSV schema documents as distribution package namespaces:
# they version packages by the distribution's own scheme (``3.4.6-6.el8``,
# ``3.1.1-2+deb9u2``, ``3.5.1+dfsg-1``), optionally scoped with a release
# suffix (``Debian:11``, ``Alpine:v3.19``, ``SUSE:Server:15``,
# ``Root:Alpine:3.18``). Verified against the schema's ecosystem table
# (https://ossf.github.io/osv-schema/ #affectedpackage-schema): package
# managers and registries (npm, PyPI, Maven, NuGet, Go, crates.io, ...),
# project namespaces (Linux, OSS-Fuzz, Android, Bitnami, Kubernetes) and
# version/score namespaces (NVD, CNA, CVSS_*) are deliberately absent —
# only distributions re-version upstream packages in their own scheme.
_DISTRIBUTION_ECOSYSTEMS = frozenset(
    {
        "AlmaLinux",
        "Alpaquita",
        "Alpine",
        "Azure Linux",
        "BellSoft Hardened Containers",
        "Chainguard",
        "CleanStart",
        "Debian",
        "Docker Hardened Images",
        "FreeBSD",
        "Mageia",
        "MinimOS",
        "Photon OS",
        "Raspberry Pi OS",
        "Red Hat",
        "Red Hat Lightwell",
        "Rocky Linux",
        "Root",
        "SUSE",
        "TuxCare",
        "Ubuntu",
        "Wolfi",
        "openEuler",
        "openSUSE",
    }
)


def _is_distribution_ecosystem(ecosystem: str | None) -> bool:
    """Whether an affected entry's ecosystem is a distribution package
    namespace (bare or with a release suffix).

    The comparison is on the namespace before the first ``:`` so the release
    suffixes the schema documents (``Debian:11``, ``Ubuntu:24.04``,
    ``Alpine:v3.19``, ``openSUSE:Leap:15.5``) match their base distribution.
    """
    if ecosystem is None:
        return False
    namespace = ecosystem.split(":", 1)[0].strip()
    return namespace in _DISTRIBUTION_ECOSYSTEMS


class VersionKey(Protocol):
    """A parsed version that orders against another of the same scheme."""

    def __lt__(self, other: Any, /) -> bool:
        """Whether this version comes before the other."""

    def __gt__(self, other: Any, /) -> bool:
        """Whether this version comes after the other."""

    def __ge__(self, other: Any, /) -> bool:
        """Whether this version is the other or comes after it."""


VersionParser = Callable[[str], VersionKey | None]


def _is_alpine_only(whitelisted_ecosystems: list[str] | None) -> bool:
    """Whether the kept advisories are Alpine ones alone, whose versions follow the apk ordering."""
    return whitelisted_ecosystems == ["Alpine"]


def _parse_pypi_version(version: str) -> packaging_version.Version | None:
    """The PyPI key of a version string, or None when it is not a Python package version."""
    try:
        return packaging_version.Version(version)
    except packaging_version.InvalidVersion:
        return None


def _select_version_parser(
    whitelisted_ecosystems: list[str] | None, ecosystems: list[str] | None
) -> VersionParser:
    """The version parser of the queried ecosystem: apk ordering for Alpine alone, PyPI ordering for PyPI,
    semver otherwise.
    """
    if _is_alpine_only(whitelisted_ecosystems) is True:
        return alpine_release.parse_version
    if ecosystems == ["PyPI"]:
        return _parse_pypi_version
    return _parse_version_key


def _covers_version(
    introduced: str | None,
    limit: str | None,
    version_key: VersionKey | None,
    parse_version: VersionParser,
    limit_inclusive: bool = False,
) -> bool:
    """Whether the interval ``[introduced, limit]`` covers the detected version.

    The limit is exclusive for ``fixed`` (the fixed version itself is safe)
    and inclusive for ``last_affected`` (that version is still affected). An
    unparsable bound or an unparsable detected version is treated as covering
    (conservative inclusion): a bound we cannot compare must not silently
    drop a fixed version from the recommendation.
    """
    if version_key is None:
        return True
    if introduced is not None and introduced not in ("", "0"):
        introduced_key = parse_version(introduced)
        if introduced_key is not None and version_key < introduced_key:
            return False
    if limit is not None:
        limit_key = parse_version(limit)
        if limit_key is not None:
            if limit_inclusive:
                if version_key > limit_key:
                    return False
            elif version_key >= limit_key:
                return False
    return True


def normalize_pypi_name(distribution_name: str) -> str:
    """Return the normalised PyPI name of a distribution (PEP 503), e.g. `Flask_Cors` -> `flask-cors`."""
    return re.sub(r"[-_.]+", "-", distribution_name.strip()).lower()


def _is_same_package(
    entry_name: str, package_name: str, ecosystems: list[str] | None
) -> bool:
    """Tell whether an advisory entry names the package, comparing PyPI names in their normalised form."""
    if ecosystems == ["PyPI"]:
        return normalize_pypi_name(entry_name) == normalize_pypi_name(package_name)
    return entry_name.lower() == package_name.lower()


def _get_fixed_versions(
    affected_data: list[dict[str, Any]] | None,
    package_name: str | None,
    package_version: str | None = None,
    ecosystems: list[str] | None = None,
    whitelisted_ecosystems: list[str] | None = None,
) -> tuple[list[str], bool]:
    """Collect the fixed-version endpoints of the affected intervals that
    cover the detected package version.

    OSV records are advisory-shaped: one record can list several packages
    (the queried library, the frameworks that bundle it, and distro builds of
    it), and one affected entry can carry several ranges — an advisory with
    several affected version intervals, one per maintained branch (e.g.
    protobuf's 3.18.3 / 3.19.5 / 3.20.2 / 4.21.6 for CVE-2022-1941). Reading
    only ``affected[0]`` / ``ranges[0]`` / ``events[1]`` picks whatever the
    record happened to list first — another package's fixed version (e.g. a
    distro build of a bundled framework), or the endpoint of an interval that
    does not cover the detected version, which yields recommendations the
    installed version already satisfies.

    Only the entries whose package name matches the queried package
    (case-insensitive; an entry without a package is treated as the queried
    package) and whose ecosystem matches one of those given, if any, are considered.
    For a query that names no distribution (no ``ecosystems``, and a whitelist
    that is not Alpine alone, such as the native libraries one),
    distribution-namespace entries
    (``Debian:11``, ``AlmaLinux:8``, ... — see
    ``_is_distribution_ecosystem``) are skipped before collecting endpoints:
    a distro's fixed version is expressed in the distribution's own version
    scheme, is not actionable for an upstream consumer, and — when it happens
    to parse as semver (``3.5.1+dfsg-1`` parses as build metadata,
    ``3.4.6-6.el8`` as a pre-release) — can outrank the real ecosystem
    endpoint. A distro revision can also carry a backported patch: the
    ``libssh2`` fix ``1.11.1-r4`` patches an upstream ``1.11.1`` that is
    still vulnerable. The records of whitelisted distributions are reported,
    without their endpoints entering the recommendation.
    Within the kept entries, every interval that covers the detected version
    contributes its ``fixed`` endpoint; the aggregate recommendation then
    takes the maximum, which names the branch the user can stay on.
    GIT ranges carry commit hashes, not versions, and are skipped for the
    version comparison.

    Returns the collected endpoints and whether any covering interval closes
    with ``last_affected`` instead of ``fixed`` — an advisory with no
    nameable safe version, for which the caller must fall back to
    recommending the latest available version rather than an endpoint that
    does not cover it.
    """
    if affected_data is None:
        return [], False
    parse_version = _select_version_parser(whitelisted_ecosystems, ecosystems)
    version_key = (
        parse_version(package_version) if package_version is not None else None
    )
    has_no_distribution = (
        ecosystems is None and _is_alpine_only(whitelisted_ecosystems) is False
    )
    fixed_versions: list[str] = []
    has_unfixed_covering_interval = False
    for affected in affected_data:
        package = affected.get("package") or {}
        entry_name = package.get("name")
        if (
            package_name is not None
            and entry_name is not None
            and _is_same_package(entry_name, package_name, ecosystems) is False
        ):
            continue
        entry_ecosystem = package.get("ecosystem")
        if (
            ecosystems is not None
            and entry_ecosystem is not None
            and _is_ecosystem_accepted(entry_ecosystem, ecosystems) is False
        ):
            continue
        if (
            has_no_distribution is True
            and _is_distribution_ecosystem(entry_ecosystem) is True
        ):
            continue
        for ranges_data in affected.get("ranges", []):
            if ranges_data.get("type") == "GIT":
                continue
            introduced: str | None = None
            for event in ranges_data.get("events", []):
                if "introduced" in event:
                    introduced = str(event["introduced"])
                    continue
                if "fixed" in event:
                    fixed_version = str(event["fixed"])
                    covered = _covers_version(
                        introduced, fixed_version, version_key, parse_version
                    )
                    if covered is True:
                        fixed_versions.append(fixed_version)
                    introduced = None
                    continue
                if "last_affected" in event:
                    covered = _covers_version(
                        introduced,
                        str(event["last_affected"]),
                        version_key,
                        parse_version,
                        limit_inclusive=True,
                    )
                    if covered is True:
                        # The affected interval ends at this version with no
                        # named safe point: no fixed version can cover the
                        # detected installation.
                        has_unfixed_covering_interval = True
                    introduced = None
    return fixed_versions, has_unfixed_covering_interval


def _get_highest_fixed_version(
    fixed_versions: list[str], package_name: str | None
) -> str:
    """Return the highest valid semantic fixed version.

    The emitted string is the parsed version's ``major.minor.patch`` — never
    the raw collected string — so an endpoint that slipped through the
    entry-level filters carrying a distribution suffix (``3.5.1+dfsg-1``)
    or pre-release segment (``3.4.6-6.el8``) is recommended in canonical
    semver form rather than verbatim. Dropping pre-release/build segments is
    conservative-safe for the "update to version >= X or later" semantics:
    ``3.5.0`` follows ``3.5.0-beta.1`` in semver precedence, so naming the
    release is always at-or-above the advisory's own first fixed version.
    """
    parsed_versions: list[semver.Version] = []
    for fixed_version in fixed_versions:
        try:
            parsed_versions.append(semver.Version.parse(fixed_version))
        except (TypeError, ValueError):
            logger.warning(
                "Ignoring invalid fixed version `%s` for %s package.",
                fixed_version,
                package_name,
            )

    if len(parsed_versions) == 0:
        return ""

    highest = max(parsed_versions)
    return f"{highest.major}.{highest.minor}.{highest.patch}"


def _get_highest_ordered_version(
    fixed_versions: list[str], package_name: str | None, parse_version: VersionParser
) -> str:
    """Return the highest valid fixed version in the ordering of `parse_version`, written as the advisory does."""
    parsed_versions: list[tuple[VersionKey, str]] = []
    for fixed_version in fixed_versions:
        version_key = parse_version(fixed_version)
        if version_key is None:
            logger.warning(
                "Ignoring invalid fixed version `%s` for %s package.",
                fixed_version,
                package_name,
            )
            continue
        parsed_versions.append((version_key, fixed_version))

    if len(parsed_versions) == 0:
        return ""

    return max(parsed_versions)[1]


def _get_cvss_v3_vector(severity_data: list[dict[str, str]]) -> str:
    if severity_data is not None and len(severity_data) > 0:
        return severity_data[0].get("score", "")

    return ""


def construct_vuln(
    parsed_vulns: list[VulnData], path: str | None = None
) -> Iterator[Vulnerability]:
    """Construct Vulnerabilities from the parse output.
    Args:
        parsed_vulns: list of VulnData.
        path: path of the dependency.
    Yields:
        Vulnerability entry.
    """
    for vuln in parsed_vulns:
        if len(vuln.cves) == 0:
            continue

        if vuln.fixed_version != "":
            recommendation = (
                f"We recommend updating `{vuln.package_name}` to a version greater than or equal to "
                f"`{vuln.fixed_version}`."
            )
        else:
            recommendation = f"We recommend updating `{vuln.package_name}` to the latest available version."

        vuln.cves.sort(reverse=True)
        title = f"Use of Outdated Vulnerable Component: {vuln.package_name}@{vuln.package_version}: {', '.join(vuln.cves[:MAX_SHOWN_CVES])}"

        if vuln.file_type is not None and vuln.file_name is not None:
            description = (
                f"Dependency `{vuln.package_name}` with version `{vuln.package_version}`"
                f" found in the `{vuln.file_type}` `{vuln.file_name}` "
                f"has a security issue.\nThe issue is identified by CVEs: `{', '.join(vuln.cves)}`."
            )
        else:
            description = (
                f"Dependency `{vuln.package_name}` with version `{vuln.package_version}`"
                f" has a security issue.\nThe issue is identified by CVEs: `{', '.join(vuln.cves)}`."
            )

        technical_detail = (
            f"#### Dependency `{vuln.package_name}`:\n"
            f"- **Version**: `{vuln.package_version}`\n"
        )
        if path is not None:
            technical_detail += f"- **Location**: {path}\n"
        osv_description = vuln.description.replace(
            "## Recommendation\n\n", "Recommendation: "
        )
        technical_detail += f"- **Description**:\n{osv_description}\n"

        short_description = f"Dependency `{vuln.package_name}` with version `{vuln.package_version}` has a security issue."

        yield Vulnerability(
            entry=kb.Entry(
                title=title,
                risk_rating=vuln.risk,
                short_description=short_description,
                description=description,
                references=build_references(vuln.references),
                security_issue=True,
                privacy_issue=False,
                has_public_exploit=False,
                targeted_by_malware=False,
                targeted_by_ransomware=False,
                targeted_by_nation_state=False,
                recommendation=recommendation,
            ),
            dna=f"Use of Outdated Vulnerable Component: {vuln.package_name}@{vuln.package_version}{f': {path}' if path is not None else ''}",
            technical_detail=technical_detail,
            risk_rating=agent_report_vulnerability_mixin.RiskRating[
                vuln.risk.upper()
                if vuln.risk.upper() in RISK_RATINGS
                else "POTENTIALLY"
            ],
        )


def build_end_of_life_vuln(
    findings: list[end_of_life.Finding],
) -> Iterator[Vulnerability]:
    """Construct Vulnerabilities from the releases past their end of life.

    Args:
        findings: list of end-of-life findings, one per product release.

    Yields:
        Vulnerability entry.
    """
    for finding in findings:
        software = f"{finding.product_label} {finding.release_name}"
        title = f"End-of-life software: {software}"
        if finding.eol is not None:
            end_of_life_date = finding.eol.isoformat()
            description = f"{software} reached end of life on {end_of_life_date}."
        else:
            end_of_life_date = "not published"
            description = f"{software} has reached end of life."

        recommendation = f"Upgrade {finding.product_label} to a supported release"
        if len(finding.supported_release_names) > 0:
            recommendation += f": {', '.join(finding.supported_release_names)}"
        recommendation += "."

        technical_detail = (
            f"#### End-of-life software `{software}`:\n"
            f"- **Release**: `{finding.release_name}`\n"
            f"- **End of life**: `{end_of_life_date}`\n"
            "- **Affected components**:\n"
        )
        for component in finding.components[:MAX_SHOWN_COMPONENTS]:
            technical_detail += f"  - `{component}`\n"
        hidden_count = len(finding.components) - MAX_SHOWN_COMPONENTS
        if hidden_count > 0:
            technical_detail += f"  - and {hidden_count} more\n"

        reference = f"{END_OF_LIFE_URL}{finding.product_name}"
        yield Vulnerability(
            entry=kb.Entry(
                title=title,
                risk_rating="HIGH",
                short_description=f"{software} no longer receives security updates.",
                description=description,
                references={reference: reference},
                security_issue=True,
                privacy_issue=False,
                has_public_exploit=False,
                targeted_by_malware=False,
                targeted_by_ransomware=False,
                targeted_by_nation_state=False,
                recommendation=recommendation,
            ),
            dna=title,
            technical_detail=technical_detail,
            risk_rating=agent_report_vulnerability_mixin.RiskRating.HIGH,
        )


def _vuln_risk_rating(
    risk: str | None, cves: list[str], api_key: str | None = None
) -> str:
    if risk is None:
        risk_ratings = [
            cve_service_api.get_cve_data_from_api(cve, api_key).risk for cve in cves
        ]
        return calculate_risk_rating(risk_ratings)

    elif risk == "MODERATE":
        return "MEDIUM"
    else:
        return risk
