"""Pytest fixture for the osv agent."""

import io
import json
import pathlib
import subprocess
import tarfile
from collections.abc import Callable
from typing import Any

import pytest
import requests
import requests_mock as rq_mock
from ostorlab.agent import definitions as agent_definitions
from ostorlab.agent.message import message
from ostorlab.runtimes import definitions as runtime_definitions
from ostorlab.utils import definitions as utils_definitions
from pytest_mock import plugin

from agent import alpine_release, cve_service_api, end_of_life, osv_agent
from agent.end_of_life import update

SVG_CONTENT = b"""<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100">
  <circle cx="50" cy="50" r="40" stroke="black" stroke-width="3" fill="red" />
</svg>"""


@pytest.fixture
def scan_message_file() -> message.Message:
    """Creates a dummy message of type v3.asset.file to be used by the agent for testing purposes."""
    selector = "v3.asset.file"
    content_path = (
        f"{pathlib.Path(__file__).parent.parent}/tests/files/package_lock.json"
    )
    with open(content_path, "rb") as lock_file:
        msg_data = {
            "content": lock_file.read(),
            "path": f"{pathlib.Path(__file__).parent.parent}/tests/files/package-lock.json",
        }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def scan_message_link() -> message.Message:
    """Creates a dummy message of type v3.asset.link to be used by the agent for testing purposes."""
    selector = "v3.asset.link"
    msg_data = {"url": "https://rexel.com/composer.lock"}

    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def scan_message_bad_file() -> message.Message:
    """Creates a dummy message of type v3.asset.file to be used by the agent for testing purposes."""
    selector = "v3.asset.file"
    path = f"{pathlib.Path(__file__).parent.parent}/tests/files/package-lock.json"
    msg_data = {"content": b"\xdd\xff\x00", "path": path}
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def empty_scan_message_file() -> message.Message:
    """Creates empty message of type v3.asset.file to be used by the agent for testing purposes."""
    selector = "v3.asset.file"
    msg_data = {"content": b"", "path": ""}
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def invalid_scan_message_file() -> message.Message:
    """Creates an invalid message of type v3.asset.file to be used by the agent for testing purposes."""
    selector = "v3.asset.file"
    msg_data = {"content": b"", "path": "test.java"}
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def workspace_scan_message_file() -> message.Message:
    """Creates a v3.asset.file message whose path is under the excluded /workspace tree."""
    selector = "v3.asset.file"
    msg_data = {"content": b'{"name": "test"}', "path": "/workspace/package-lock.json"}
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture()
def test_agent_with_exclude_path_regexes(
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> osv_agent.OSVAgent:
    """OSV agent configured to exclude files under /workspace."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/osv",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[
                utils_definitions.Arg(
                    name="exclude_path_regexes",
                    type="array",
                    value=json.dumps([r"^/workspace(/|$)"]).encode(),
                )
            ],
            healthcheck_port=0,
            redis_url="redis://guest:guest@localhost:6379",
        )
        return osv_agent.OSVAgent(definition, settings)


@pytest.fixture
def blacklisted_scan_message_file() -> message.Message:
    """Creates an invalid message of type v3.asset.file to be used by the agent for testing purposes."""
    selector = "v3.asset.file"
    msg_data = {"content": b"2132154645645", "path": "test.dex"}
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def blacklisted_scan_message_content() -> message.Message:
    """Creates an invalid message of type v3.asset.file to be used by the agent for testing purposes."""
    selector = "v3.asset.file"
    msg_data = {"content": SVG_CONTENT, "path": ""}
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def mocked_osv_scanner(
    fake_osv_output: str,
) -> Callable[..., subprocess.CompletedProcess[str]]:
    """Creates a mocked osv scanner that returns a CompletedProcess object with the provided osv_output."""

    def scan(
        *popenargs: Any,
        **kwargs: Any,
    ) -> subprocess.CompletedProcess[str]:
        if "package-lock.json" in popenargs[0]:
            return subprocess.CompletedProcess(popenargs, 0, fake_osv_output, None)

        return subprocess.CompletedProcess(popenargs, 0, """{"results":[]}""", None)

    return scan


@pytest.fixture
def scan_message_file_no_name() -> message.Message:
    """Creates a dummy message with no name `path`
    provided of type v3.asset.file to be used by the agent for testing purposes."""
    selector = "v3.asset.file"
    msg_data = {"content": b"May the force be with you"}
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def scan_message_file_content_url() -> message.Message:
    """Creates a dummy message with no name `path` provided of type v3.asset.file to be used
    by the agent for testing purposes."""
    selector = "v3.asset.file"
    msg_data = {
        "content_url": b"https://ostorlab.co/requirements.txt",
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture()
def test_agent(
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> osv_agent.OSVAgent:
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/semgrep",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[],
            healthcheck_port=0,
            redis_url="redis://guest:guest@localhost:6379",
        )
        return osv_agent.OSVAgent(definition, settings)


@pytest.fixture
def scan_message_sbom_file() -> message.Message:
    """Creates a v3.asset.file message of a CycloneDX SBOM with a component past its end of life."""
    content = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {"type": "library", "name": "django", "purl": "pkg:pypi/django@1.11.0"}
        ],
    }
    return message.Message.from_data(
        "v3.asset.file",
        data={"content": json.dumps(content).encode(), "path": "upload.json"},
    )


@pytest.fixture()
def test_agent_with_reporting_engine(
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> osv_agent.OSVAgent:
    """OSV agent configured to report to the reporting engine."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/osv",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[
                utils_definitions.Arg(
                    name="api_reporting_engine_base_url",
                    type="string",
                    value=json.dumps("https://reporting.test/apis/robot").encode(),
                ),
                utils_definitions.Arg(
                    name="reporting_engine_api_key",
                    type="string",
                    value=json.dumps("api-key").encode(),
                ),
                utils_definitions.Arg(
                    name="reference_scan_id",
                    type="number",
                    value=json.dumps(42).encode(),
                ),
            ],
            healthcheck_port=0,
            redis_url="redis://guest:guest@localhost:6379",
        )
        return osv_agent.OSVAgent(definition, settings)


@pytest.fixture
def valid_lock_file_content() -> bytes:
    return b""""unicode-match-property-ecmascript": {
      "version": "1.0.4",
      "resolved": "https://registry.npmjs.org/unicode-match-property-ecmascript/-/unicode-match-property-ecmascript-1.0.4.tgz",
      "integrity": "sha512-L4Qoh15vTfntsn4P1zqnHulG0LdXgjSO035fEpdtp6YxXhMT51Q6vgM5lYdG/5X3MjS+k/Y9Xw4SFCY9IkR0rg==",
      "dev": true,
      "requires": {
        "unicode-canonical-property-names-ecmascript": "^1.0.4",
        "unicode-property-aliases-ecmascript": "^1.0.4"
      }
    }"""


@pytest.fixture
def invalid_lock_file_content() -> bytes:
    return b""


@pytest.fixture
def invalid_lock_file_path() -> str:
    return "/invalid/lock/file/path"


@pytest.fixture
def valid_lock_file_path() -> str:
    return "/valid/lock/file/path.lock"


@pytest.fixture
def osv_output_as_dict() -> dict[str, str]:
    """Return a temporary file and write JSON data to it"""
    with open(
        f"{pathlib.Path(__file__).parent.parent}/tests/files/osv_output.json",
        "r",
        encoding="utf-8",
    ) as of:
        data: dict[str, str] = json.load(of)
    return data


@pytest.fixture(name="fake_osv_output")
def osv_output() -> str:
    """Return a temporary file and write JSON data to it"""
    with open(
        f"{pathlib.Path(__file__).parent.parent}/tests/files/osv_output.json",
        "r",
        encoding="utf-8",
    ) as of:
        data = of.read()
    return data


@pytest.fixture(name="fake_osv_output_missing_cve")
def osv_output_missing_cve() -> str:
    """Return a temporary file and write JSON data to it"""
    with open(
        f"{pathlib.Path(__file__).parent.parent}/tests/files/osv_output_missing_cve.json",
        "r",
        encoding="utf-8",
    ) as of:
        data = of.read()
    return data


@pytest.fixture(name="nvd_output")
def nvd_output() -> str:
    """Return a temporary file and write JSON data to it"""
    with open(
        f"{pathlib.Path(__file__).parent.parent}/tests/files/nvd_output.json",
        "r",
        encoding="utf-8",
    ) as of:
        data = of.read()
    return data


@pytest.fixture
def output_file(tmp_path: pathlib.Path) -> str:
    """Create a temporary file and write JSON data to it"""
    data = {"key": "value"}
    file_path = f"{tmp_path}/output.json"
    with open(str(file_path), "w", encoding="utf-8") as f:
        json.dump(data, f)
    return str(file_path)


@pytest.fixture(name="osv_api_output")
def osv_api_output() -> dict[str, Any]:
    """Read and return the OSV API output from a file as a dict."""
    file_path = (
        f"{pathlib.Path(__file__).parent.parent}/tests/files/osv_api_output.json"
    )
    data = pathlib.Path(file_path).read_text(encoding="utf-8")
    json_data: dict[str, Any] = json.loads(data)
    return json_data


@pytest.fixture(name="osv_api_output_risk_lower")
def osv_api_output_risk_lower() -> dict[str, Any]:
    """Read and return the OSV API output from a file as a dict."""
    file_path = f"{pathlib.Path(__file__).parent.parent}/tests/files/osv_api_output_risk_lower.json"
    data = pathlib.Path(file_path).read_text(encoding="utf-8")
    json_data: dict[str, Any] = json.loads(data)
    return json_data


@pytest.fixture(name="osv_api_output_risk_missing")
def osv_api_output_risk_missing() -> dict[str, Any]:
    """Read and return the OSV API output from a file as a dict."""
    file_path = f"{pathlib.Path(__file__).parent.parent}/tests/files/osv_api_output_risk_missing.json"
    data = pathlib.Path(file_path).read_text(encoding="utf-8")
    json_data: dict[str, Any] = json.loads(data)
    return json_data


@pytest.fixture(name="osv_api_output_risk_invalid")
def osv_api_output_risk_invalid() -> dict[str, Any]:
    """Read and return the OSV API output from a file as a dict."""
    file_path = f"{pathlib.Path(__file__).parent.parent}/tests/files/osv_api_output_risk_invalid.json"
    data = pathlib.Path(file_path).read_text(encoding="utf-8")
    json_data: dict[str, Any] = json.loads(data)
    return json_data


@pytest.fixture(name="osv_api_output_opencv340")
def osv_api_output_opencv340() -> dict[str, Any]:
    """Read and return the recorded OSV API response for opencv@3.4.0.

    Recorded from ``https://api.osv.dev/v1/query`` (``version`` 3.4.0,
    ``package.name`` opencv, no ecosystem) so the tests never depend on the
    live catalog evolving: at recording time the response carried 27 records
    across the npm, Debian, AlmaLinux, Ubuntu, Mageia and openSUSE
    ecosystems, including the distro-format fixed versions (e.g.
    ``3.4.6-6.el8``) that exercise the distribution-namespace skip.
    """
    file_path = f"{pathlib.Path(__file__).parent.parent}/tests/files/osv_api_output_opencv340.json"
    data = pathlib.Path(file_path).read_text(encoding="utf-8")
    json_data: dict[str, Any] = json.loads(data)
    return json_data


@pytest.fixture(name="osv_api_output_opencv600_npm")
def osv_api_output_opencv600_npm() -> dict[str, Any]:
    """Read and return the recorded npm-scoped OSV response for opencv@6.0.0.

    Recorded from ``https://api.osv.dev/v1/query`` (``version`` 6.0.0,
    ``package`` opencv / npm — the exact request the agent issues for a
    ``JAVASCRIPT_LIBRARY`` fingerprint, whose ecosystem mapping resolves to
    the single npm ecosystem). At recording time it carried the two node-opencv
    advisories fixing the CVE-2019-10061 command injection in 6.1.0.
    """
    file_path = f"{pathlib.Path(__file__).parent.parent}/tests/files/osv_api_output_opencv600.json"
    data = pathlib.Path(file_path).read_text(encoding="utf-8")
    json_data: dict[str, Any] = json.loads(data)
    return json_data


@pytest.fixture
def elf_library_fingerprint_msg() -> message.Message:
    selector = "v3.fingerprint.file.library"
    msg_data = {
        "library_name": "opencv",
        "library_version": "4.9.0",
        "library_type": "ELF_LIBRARY",
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def android_library_finger_print() -> message.Message:
    selector = "v3.fingerprint.file.android.library"
    msg_data = {
        "path": "/workspace/go.mod",
        "package_name": "com.app.package",
        "library_name": "opencv",
        "library_version": "4.9.0",
        "library_type": "ELF_LIBRARY",
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def go_mod_file_message() -> message.Message:
    """Creates a dummy message of type v3.asset.file for go.mod file."""
    selector = "v3.asset.file"
    go_mod_content = b"""module example.com/myapp

go 1.21

require (
    github.com/gin-gonic/gin v1.9.0
)
"""
    msg_data = {"content": go_mod_content, "path": "/workspace/go.mod"}
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def go_sum_file_message() -> message.Message:
    """Creates a dummy message of type v3.asset.file for go.sum file."""
    selector = "v3.asset.file"
    go_sum_content = b"""github.com/gin-gonic/gin v1.9.0 h1:test
github.com/gin-gonic/gin v1.9.0/go.mod h1:test
"""
    msg_data = {"content": go_sum_content, "path": "/workspace/go.sum"}
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def repository_asset_message() -> message.Message:
    """Creates a repository asset message for shared-volume repository scanning."""
    selector = "v3.asset.repository"
    msg_data = {
        "repository_url": "https://github.com/org/repo.git",
        "commit_hash": "a1a10cdbc6551ba359169a3033f193b7f8c1b95d",
        "provider": "GITHUB",
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def repository_archive_asset_message() -> message.Message:
    """Creates a repository archive asset message for shared-volume repository scanning."""
    selector = "v3.asset.file.repository_archive"
    msg_data = {
        "content_url": "https://example.com/uploads/cc3714/archive/main.zip",
        "path": "repo-main.zip",
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def repository_archive_asset_message_without_content_url() -> message.Message:
    """Creates a repository archive asset message missing its content url."""
    selector = "v3.asset.file.repository_archive"
    msg_data = {"path": "repo-main.zip"}
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def fake_go_osv_output() -> str:
    """Return fake OSV output for Go module scanning."""
    return json.dumps(
        {
            "results": [
                {
                    "source": {"path": "/workspace/go.mod", "type": "lockfile"},
                    "packages": [
                        {
                            "package": {
                                "name": "github.com/gin-gonic/gin",
                                "version": "1.9.0",
                                "ecosystem": "Go",
                            },
                            "vulnerabilities": [
                                {
                                    "id": "GO-2024-1234",
                                    "aliases": ["CVE-2024-1234"],
                                    "summary": "Test vulnerability in gin",
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )


@pytest.fixture
def scan_message_file_content_url_empty_path() -> message.Message:
    """Creates a dummy message of type v3.asset.file carrying a content url and an empty `path`,
    as emitted by the runtime when the asset is injected from a source url."""
    selector = "v3.asset.file"
    msg_data = {
        "content_url": "https://storage.googleapis.com/ostorlabapps/uploads/e511cdea?X-Goog-Expires=604800",
        "path": "",
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def scan_message_file_content_url_supported_name() -> message.Message:
    """Creates a dummy message of type v3.asset.file whose content url basename is a supported
    dependency file name."""
    selector = "v3.asset.file"
    msg_data = {
        "content_url": "https://storage.googleapis.com/ostorlabapps/uploads/package-lock.json",
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture()
def osv_agent_with_scope_factory(
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> Callable[[str], osv_agent.OSVAgent]:
    """Returns a builder of OSV agents configured with a given scope URLs regex."""
    del agent_persist_mock

    def _build(scope_urls_regex: str) -> osv_agent.OSVAgent:
        with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
            definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
            settings = runtime_definitions.AgentSettings(
                key="agent/ostorlab/osv",
                bus_url="NA",
                bus_exchange_topic="NA",
                args=[
                    utils_definitions.Arg(
                        name="scope_urls_regex",
                        type="string",
                        value=json.dumps(scope_urls_regex).encode(),
                    )
                ],
                healthcheck_port=0,
                redis_url="redis://guest:guest@localhost:6379",
            )
            return osv_agent.OSVAgent(definition, settings)

    return _build


def _read_json_file(name: str) -> dict[str, Any]:
    """Read a JSON fixture from the tests files directory."""
    path = pathlib.Path(__file__).parent / "files" / name
    json_data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return json_data


@pytest.fixture
def osvapi_busybox_unscoped() -> dict[str, Any]:
    """Trimmed OSV API answer for busybox queried without an ecosystem."""
    return _read_json_file("osvapi_busybox_noeco.json")


@pytest.fixture
def osvapi_curl_debian10() -> dict[str, Any]:
    """OSV API answer for curl queried with the Debian:10 ecosystem."""
    return _read_json_file("osvapi_curl_Debian10.json")


@pytest.fixture
def osvapi_putty_unscoped() -> dict[str, Any]:
    """Trimmed OSV API answer for putty queried without an ecosystem."""
    return _read_json_file("osvapi_putty_noeco.json")


@pytest.fixture
def pe_library_fingerprint_msg() -> message.Message:
    """Library fingerprint of a Windows PE file."""
    selector = "v3.fingerprint.file.library"
    msg_data = {
        "library_name": "putty",
        "library_version": "0.80.0",
        "library_type": "PE_LIBRARY",
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture(autouse=True)
def clear_cve_cache() -> None:
    """Start every test with an empty NVD lookup cache."""
    cve_service_api._cve_cache.clear()


@pytest.fixture
def alpine_package_fingerprint_msg() -> message.Message:
    """Library fingerprint of an Alpine package."""
    selector = "v3.fingerprint.file.library"
    msg_data = {
        "library_name": "curl",
        "library_version": "8.14.1-r1",
        "library_type": "ALPINE_PACKAGE",
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def osvapi_alpine_curl() -> dict[str, Any]:
    """OSV answer for curl 8.14.1-r1 on Alpine:v3.20: an advisory fixed in 8.14.1-r2."""
    return {
        "vulns": [
            {
                "id": "ALPINE-CVE-2025-10148",
                "details": "curl's WebSocket code did not update the mask pattern for each frame.",
                "aliases": ["CVE-2025-10148"],
                "affected": [
                    {
                        "package": {"name": "curl", "ecosystem": "Alpine:v3.20"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [
                                    {"introduced": "8.11.0"},
                                    {"fixed": "8.14.1-r2"},
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }


def _serve_alpine_curl_index(url: str, timeout: int) -> requests.Response:
    """Answer an index download: curl 8.14.1-r2 in `v3.20`, 8.14.1-r3 in `v3.21`, no package elsewhere."""
    versions = {"v3.20": "8.14.1-r2", "v3.21": "8.14.1-r3"}
    version = versions.get(url.split("/")[4]) if "/main/" in url else None
    data = b"" if version is None else f"P:curl\nV:{version}\no:curl\n".encode()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        info = tarfile.TarInfo("APKINDEX")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    response = requests.Response()
    response.status_code = 200
    response._content = buffer.getvalue()
    return response


@pytest.fixture
def alpine_curl_indexes(mocker: plugin.MockerFixture) -> None:
    """Publish Alpine indexes in which curl 8.14.1-r1 fits `v3.20` and `v3.21`."""
    mocker.patch(
        "agent.alpine_release.requests.get", side_effect=_serve_alpine_curl_index
    )


@pytest.fixture(autouse=True)
def clear_alpine_release_indexes() -> None:
    """Start every test without cached Alpine indexes."""
    alpine_release._RELEASE_INDEXES.clear()


def _make_eol_release(
    name: str, release_date: str, eol: str | None, ended: bool
) -> dict[str, Any]:
    """One release as the endoflife.date API returns it."""
    return {"name": name, "releaseDate": release_date, "eolFrom": eol, "isEol": ended}


def _make_eol_product(
    name: str,
    label: str,
    package_urls: list[str],
    releases: list[dict[str, Any]],
) -> dict[str, Any]:
    """One product as the endoflife.date API returns it."""
    return {
        "name": name,
        "label": label,
        "identifiers": [{"type": "purl", "id": url} for url in package_urls],
        "releases": releases,
    }


@pytest.fixture
def eol_api_products() -> list[dict[str, Any]]:
    """Products of the endoflife.date API with releases far in the past and far in the future."""
    ended = [_make_eol_release("1", "2000-01-01", "2001-01-01", True)]
    return [
        _make_eol_product(
            "django",
            "Django",
            ["pkg:pypi/django", "pkg:deb/debian/python-django"],
            [
                _make_eol_release("6.0", "2025-12-03", "2999-04-30", False),
                _make_eol_release("5.2", "2025-04-02", "2999-04-30", False),
                _make_eol_release("3.2", "2021-04-06", "2024-04-01", True),
                _make_eol_release("1.10", "2016-08-01", "2999-01-01", False),
                _make_eol_release("1.1", "2009-07-29", "2011-01-01", True),
            ],
        ),
        _make_eol_product(
            "angular",
            "Angular",
            ["pkg:npm/%40angular/core"],
            [_make_eol_release("12", "2021-05-13", "2022-11-12", True)],
        ),
        _make_eol_product(
            "spring-boot",
            "Spring Boot",
            [
                "pkg:maven/org.springframework.boot/spring-boot",
                "pkg:maven/org.springframework.boot/spring-boot-starter-web",
            ],
            [_make_eol_release("2.7", "2022-05-31", "2023-06-30", True)],
        ),
        _make_eol_product(
            "laravel",
            "Laravel",
            ["pkg:composer/laravel/framework"],
            [_make_eol_release("8", "2020-09-08", "2023-01-24", True)],
        ),
        _make_eol_product(
            "log4j",
            "Apache Log4j",
            ["pkg:maven/org.apache.logging.log4j/log4j-core"],
            [
                _make_eol_release("2", "2014-07-12", None, False),
                _make_eol_release("2.12", "2019-06-26", "2021-12-14", True),
                _make_eol_release("1", "2001-01-08", None, True),
            ],
        ),
        _make_eol_product(
            "zope",
            "Zope",
            ["pkg:pypi/Zope.Interface_X"],
            ended,
        ),
        _make_eol_product("first", "First", ["pkg:npm/shared"], ended),
        _make_eol_product("second", "Second", ["pkg:npm/shared"], ended),
        _make_eol_product(
            "distribution",
            "Distribution",
            [
                "pkg:rpm/redhat/nginx",
                "pkg:deb/debian/nginx",
                "pkg:apk/alpine/nginx",
                "pkg:alpm/arch/nginx",
                "pkg:oci/nginx?repository_url=cgr.dev/chainguard",
                "pkg:swid/nginx?tag_id=nginx",
            ],
            ended,
        ),
    ]


@pytest.fixture
def end_of_life_data(
    eol_api_products: list[dict[str, Any]],
    requests_mock: rq_mock.mocker.Mocker,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> pathlib.Path:
    """Replace the data file shipped with the agent by one built from the test products."""
    path = tmp_path / "endoflife.json.gz"
    requests_mock.get(update.API_URL, json={"result": eol_api_products})
    update.update(path)
    monkeypatch.setattr(end_of_life, "DATA_PATH", path)
    return path
