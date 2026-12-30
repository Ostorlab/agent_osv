"""Unittests for OSV agent."""

import functools
import json
import logging
import pathlib
import re
import subprocess
from collections.abc import Callable
from typing import Any

import pytest
import requests
import requests_mock as rq_mock
from ostorlab.agent.message import message
from pytest_mock import plugin

from agent import cve_service_api, osv_agent, osv_output_handler, utils


def testAgentOSV_whenAnalysisRunsWithoutPathWithContent_processMessage(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
    osv_output_as_dict: dict[str, str],
    fake_osv_output: str,
) -> None:
    """Unittest for the full life cycle of the agent:
    case where the osv analysis runs without a path provided and without errors and yields vulnerabilities.
    """
    cve_data = cve_service_api.CVE(
        risk="HIGH",
        description="description",
        fixed_version="2",
        cvss_v3_vector=None,
    )

    subprocess_mock = mocker.patch(
        "agent.osv_agent._run_command", return_value=fake_osv_output
    )
    mocker.patch(
        "agent.osv_output_handler.read_output_file_as_dict",
        return_value=osv_output_as_dict,
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)
    mocker.patch("agent.osv_output_handler.calculate_risk_rating", return_value="HIGH")

    test_agent.process(scan_message_file)

    assert "/usr/local/bin/osv-scanner --format json --lockfile" in " ".join(
        subprocess_mock.call_args.args[0]
    )
    assert len(agent_mock) > 0
    assert (
        agent_mock[0].data["title"]
        == "Use of Outdated Vulnerable Component: protobuf@3.20.1: CVE-2022-1941"
    )
    assert (
        agent_mock[0].data["dna"]
        == "Use of Outdated Vulnerable Component: protobuf@3.20.1"
    )
    assert agent_mock[0].data["risk_rating"] == "HIGH"


def testAgentOSV_whenAnalysisRunsWithoutURL_processMessage(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_link: message.Message,
    mocker: plugin.MockerFixture,
    osv_output_as_dict: dict[str, str],
    fake_osv_output: str,
) -> None:
    """Unittest for the full life cycle of the agent:
    case where the osv analysis runs with a link and without errors and yields vulnerabilities.
    """
    cve_data = cve_service_api.CVE(
        risk="HIGH",
        description="description",
        fixed_version="2",
        cvss_v3_vector=None,
    )

    subprocess_mock = mocker.patch(
        "agent.osv_agent._run_command", return_value=fake_osv_output
    )
    mocker.patch(
        "agent.osv_output_handler.read_output_file_as_dict",
        return_value=osv_output_as_dict,
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)
    mocker.patch("agent.osv_output_handler.calculate_risk_rating", return_value="HIGH")

    test_agent.process(scan_message_link)

    assert "/usr/local/bin/osv-scanner --format json --lockfile" in " ".join(
        subprocess_mock.call_args.args[0]
    )
    assert len(agent_mock) > 0
    assert (
        agent_mock[0].data["title"]
        == "Use of Outdated Vulnerable Component: protobuf@3.20.1: CVE-2022-1941"
    )
    assert (
        agent_mock[0].data["dna"]
        == "Use of Outdated Vulnerable Component: protobuf@3.20.1"
    )
    assert agent_mock[0].data["risk_rating"] == "HIGH"
    assert agent_mock[0].data.get("vulnerability_location") is not None
    assert (
        agent_mock[0]
        .data.get("vulnerability_location", {})
        .get("domain_name", {})
        .get("name")
        == "rexel.com"
    )


def testAgentOSV_whenAnalysisRunsWithBadFile_noCrash(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_bad_file: message.Message,
    mocker: plugin.MockerFixture,
    osv_output_as_dict: dict[str, str],
    fake_osv_output: str,
) -> None:
    """Unittest for the full life cycle of the agent:
    case where the osv analysis runs without a path provided and without errors and yields vulnerabilities.
    """
    cve_data = cve_service_api.CVE(
        risk="HIGH",
        description="description",
        fixed_version="2",
        cvss_v3_vector=None,
    )

    subprocess_mock = mocker.patch(
        "agent.osv_agent._run_command", return_value=fake_osv_output
    )
    mocker.patch(
        "agent.osv_output_handler.read_output_file_as_dict",
        return_value=osv_output_as_dict,
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)
    mocker.patch("agent.osv_output_handler.calculate_risk_rating", return_value="HIGH")

    test_agent.process(scan_message_bad_file)

    assert "/usr/local/bin/osv-scanner --format json --lockfile" in " ".join(
        subprocess_mock.call_args.args[0]
    )
    assert len(agent_mock) > 0


def testAgentOSV_whenAnalysisRunsWithoutPathWithoutContent_notProcessMessage(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    empty_scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unittest for the full life cycle of the agent:
    case where the osv analysis runs without a path provided and without errors and yields vulnerabilities.
    """

    subprocess_mock = mocker.patch("agent.osv_agent._run_command")
    mocker.patch("agent.osv_output_handler.calculate_risk_rating", return_value="HIGH")

    test_agent.process(empty_scan_message_file)

    assert subprocess_mock.call_count == 0
    assert len(agent_mock) == 0


def testAgentOSV_whenAnalysisRunsWithInvalidFile_notProcessMessage(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    invalid_scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unittest for the full life cycle of the agent:
    case where the osv analysis runs without a path provided and without errors and yields vulnerabilities.
    """

    subprocess_mock = mocker.patch("agent.osv_agent._run_command")
    mocker.patch("agent.osv_output_handler.calculate_risk_rating", return_value="HIGH")

    test_agent.process(invalid_scan_message_file)

    assert subprocess_mock.call_count == 0
    assert len(agent_mock) == 0


def testAgentOSV_whenFilePathIsExcluded_notProcessMessage(
    test_agent_with_exclude_path_regexes: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    workspace_scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """A file whose path matches an exclude pattern is skipped: no scan, no emitted message."""
    subprocess_mock = mocker.patch("agent.osv_agent._run_command")

    test_agent_with_exclude_path_regexes.process(workspace_scan_message_file)

    assert subprocess_mock.call_count == 0
    assert len(agent_mock) == 0


def testAgentOSV_whenAnalysisRunsWithBlackListedFile_notProcessMessage(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    blacklisted_scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unittest for the full life cycle of the agent:
    case where the osv analysis runs without a path provided and without errors and yields vulnerabilities.
    """

    subprocess_mock = mocker.patch("agent.osv_agent._run_command")

    test_agent.process(blacklisted_scan_message_file)

    assert subprocess_mock.call_count == 0
    assert len(agent_mock) == 0


def testAgentOSV_whenAnalysisRunsWithBlackListedContent_notProcessMessage(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    blacklisted_scan_message_content: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unittest for the full life cycle of the agent:
    case where the osv analysis runs without a path provided and without errors and yields vulnerabilities.
    """

    subprocess_mock = mocker.patch("agent.osv_agent._run_command")

    test_agent.process(blacklisted_scan_message_content)

    assert subprocess_mock.call_count == 0
    assert len(agent_mock) == 0


def testAgentOSV_whenAnalysisRunsWithNoFileName_shouldBruteForceTheName(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_file_no_name: message.Message,
    mocker: plugin.MockerFixture,
    mocked_osv_scanner: Callable[..., subprocess.CompletedProcess[str]],
) -> None:
    """Unittest for the full life cycle of the agent:
    case where the osv analysis runs without a path provided and without errors and yields vulnerabilities.
    """

    mocker.patch("time.sleep")
    mocker.patch("subprocess.run", mocked_osv_scanner)
    mocker.patch("agent.osv_output_handler.calculate_risk_rating", return_value="HIGH")

    test_agent.process(scan_message_file_no_name)

    assert len(agent_mock) == 1


def _scan_poetry_lock_file(
    osv_output: str, command: list[str], **kwargs: Any
) -> subprocess.CompletedProcess[str]:
    """Report vulnerabilities under the two names that fit a Poetry lock file, and none under the others."""
    if command[-1] in ("poetry.lock", "pdm.lock"):
        return subprocess.CompletedProcess(command, 1, osv_output, None)
    return subprocess.CompletedProcess(command, 0, '{"results": []}', None)


def testAgentOSV_whenSeveralNamesFitTheFile_shouldStopAtTheFirstWithVulnerabilities(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_file_no_name: message.Message,
    mocker: plugin.MockerFixture,
    fake_osv_output: str,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A Poetry lock file is read as Cargo.lock with no package, then gives the same vulnerabilities as poetry.lock
    and as pdm.lock: the empty result does not end the search and the vulnerabilities are reported once."""
    monkeypatch.chdir(tmp_path)
    subprocess_mock = mocker.patch(
        "subprocess.run",
        side_effect=functools.partial(_scan_poetry_lock_file, fake_osv_output),
    )
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH",
            description="description",
            fixed_version="2",
            cvss_v3_vector=None,
        ),
    )

    test_agent.process(scan_message_file_no_name)

    scanned_names = [call.args[0][-1] for call in subprocess_mock.call_args_list]
    assert "Cargo.lock" in scanned_names
    assert scanned_names[-1] == "poetry.lock"
    assert len(agent_mock) == 1


@pytest.mark.parametrize(
    "content, path, file_name",
    [
        (
            b'\xef\xbb\xbf{"bomFormat": "CycloneDX", "specVersion": "1.5"}',
            "",
            "bom.json",
        ),
        (b'{"spdxVersion": "SPDX-2.3", "packages": []}', "", "sbom.spdx.json"),
        (b'{"bomFormat": "CycloneDX", "specVersion": "1.5"}', "bom.json", "bom.json"),
        (
            b'{"spdxVersion": "SPDX-2.3", "packages": []}',
            "/uploads/inventory-export.json",
            "sbom.spdx.json",
        ),
    ],
)
def testAgentOSV_whenFileIsSbom_scansItUnderTheNameOfItsFormat(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    fake_osv_output: str,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    content: bytes,
    path: str,
    file_name: str,
) -> None:
    """An SBOM is recognised from its content, with or without a file name: it is scanned once, under a name
    OSV scanner accepts for its format and without a byte order mark."""
    monkeypatch.chdir(tmp_path)
    cve_data = cve_service_api.CVE(
        risk="HIGH",
        description="description",
        fixed_version="2",
        cvss_v3_vector=None,
    )
    subprocess_mock = mocker.patch(
        "subprocess.run",
        return_value=subprocess.CompletedProcess([], 0, fake_osv_output, None),
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)
    mocker.patch("agent.osv_output_handler.calculate_risk_rating", return_value="HIGH")

    test_agent.process(
        message.Message.from_data(
            "v3.asset.file", data={"content": content, "path": path}
        )
    )

    assert [call.args[0][-1] for call in subprocess_mock.call_args_list] == [file_name]
    assert (tmp_path / file_name).read_bytes().startswith(b"{") is True
    assert len(agent_mock) == 1


def testAgentOSV_whenFileNameIsNotSupported_shouldNotScanNorEmit(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """A file carrying a non-dependency name (e.g. a markdown note) must be skipped
    instead of being brute-forced against every supported format."""
    subprocess_mock = mocker.patch("agent.osv_agent._run_command")
    message_markdown_file = message.Message.from_data(
        "v3.asset.file",
        data={
            "content": b"# Notes\nsome documentation mentioning requirements.txt",
            "path": "/workspace/notes/reconnaissance-template-inventory.md",
        },
    )

    test_agent.process(message_markdown_file)

    assert subprocess_mock.call_count == 0
    assert len(agent_mock) == 0


def testAgentOSV_withContentUrl_shouldDownloadFileContentAndBrutForceTheFileName(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    requests_mock: rq_mock.mocker.Mocker,
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_file_content_url: message.Message,
    mocker: plugin.MockerFixture,
    mocked_osv_scanner: Callable[..., subprocess.CompletedProcess[str]],
) -> None:
    """Unittest for the full life cycle of the agent:
    case where the osv analysis runs without a path provided and without errors and yields vulnerabilities.
    """
    cve_data = cve_service_api.CVE(
        risk="HIGH",
        description="description",
        fixed_version="2",
        cvss_v3_vector=None,
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)
    mocker.patch("subprocess.run", mocked_osv_scanner)
    mocker.patch("agent.osv_output_handler.calculate_risk_rating", return_value="HIGH")
    mocked_requests = requests_mock.get(
        "https://ostorlab.co/requirements.txt", content=b"ostorlab"
    )
    test_agent.process(scan_message_file_content_url)

    assert len(agent_mock) == 1
    assert mocked_requests.call_count == 1


def testAgentOSV_whenFingerprintMessage_processMessage(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    osv_api_output: dict[str, Any],
) -> None:
    """Unit test for the full life cycle of the agent:
    case where the osv scan a package.
    """
    mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api", return_value=osv_api_output
    )
    selector = "v3.fingerprint.file.library"
    msg_data = {"library_name": "lodash", "library_version": "4.7.11"}
    msg = message.Message.from_data(selector, data=msg_data)

    test_agent.process(msg)

    assert (
        agent_mock[0].data["title"]
        == "Use of Outdated Vulnerable Component: lodash@4.7.11: CVE-2021-23337, CVE-2020-8203, CVE-2020-28500, CVE-2019-10744, CVE-2019-1010266, CVE-2018-3721, CVE-2018-16487"
    )
    assert agent_mock[0].data["risk_rating"] == "CRITICAL"
    assert (
        agent_mock[0].data["dna"]
        == "Use of Outdated Vulnerable Component: lodash@4.7.11"
    )


def testAgentOSV_whenRiskLowerCase_doesNotCrash(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    osv_api_output_risk_lower: dict[str, Any],
) -> None:
    """Ensure that the agent does not crash when the risk is in lowercase."""
    mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api",
        return_value=osv_api_output_risk_lower,
    )
    selector = "v3.fingerprint.file.library"
    msg_data = {"library_name": "lodash", "library_version": "4.7.11"}
    msg = message.Message.from_data(selector, data=msg_data)

    test_agent.process(msg)

    assert (
        agent_mock[0].data["title"]
        == "Use of Outdated Vulnerable Component: lodash@4.7.11: CVE-2021-23337, CVE-2020-8203, CVE-2020-28500, CVE-2019-10744, CVE-2019-1010266, CVE-2018-3721, CVE-2018-16487"
    )
    assert (
        agent_mock[0].data["dna"]
        == "Use of Outdated Vulnerable Component: lodash@4.7.11"
    )

    assert agent_mock[0].data["risk_rating"] == "CRITICAL"
    assert (
        """- [CVE-2018-3721](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2018-3721) : Versions of `lodash` before 4.17.5 are vulnerable to prototype pollution. 

The vulnerable functions are 'defaultsDeep', 'merge', and 'mergeWith' which allow a malicious user to modify the prototype of `Object` via `__proto__` causing the addition or modification of an existing property that will exist on all objects.
"""
    ) in agent_mock[0].data["technical_detail"]

    assert (
        """Recommendation: Update to version 4.17.5 or later.
- [CVE-2018-16487](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2018-16487) : Versions of `lodash` before 4.17.11 are vulnerable to prototype pollution. 

The vulnerable functions are 'defaultsDeep', 'merge', and 'mergeWith' which allow a malicious user to modify the prototype of `Object` via `{constructor: {prototype: {...}}}` causing the addition or modification of an existing property that will exist on all objects."""
    ) in agent_mock[0].data["technical_detail"]
    assert (
        agent_mock[0].data["short_description"]
        == "Dependency `lodash` with version `4.7.11` has a security issue."
    )
    assert agent_mock[0].data["description"] == (
        """Dependency `lodash` with version `4.7.11` has a security issue.
The issue is identified by CVEs: `CVE-2021-23337, CVE-2020-8203, CVE-2020-28500, CVE-2019-10744, CVE-2019-1010266, CVE-2018-3721, CVE-2018-16487`."""
    )


def testAgentOSV_whenMultipleVulns_groupByFingerprint(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    osv_api_output_risk_missing: dict[str, Any],
) -> None:
    """Ensure that the agent does not crash when the risk is missing and default to potentially."""
    mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api",
        return_value=osv_api_output_risk_missing,
    )

    class MockCveData:
        risk = "CRITICAL"

        def __init__(self, cve_id: str, api_key: str | None = None):
            del cve_id
            del api_key

    mocker.patch("agent.cve_service_api.get_cve_data_from_api", side_effect=MockCveData)

    selector = "v3.fingerprint.file.library"
    msg_data = {"library_name": "lodash", "library_version": "4.7.11"}
    msg = message.Message.from_data(selector, data=msg_data)

    test_agent.process(msg)

    assert (
        agent_mock[0].data["title"]
        == "Use of Outdated Vulnerable Component: lodash@4.7.11: CVE-2021-23337, CVE-2020-8203, CVE-2020-28500, CVE-2019-10744, CVE-2019-1010266, CVE-2018-3721, CVE-2018-16487"
    )
    assert (
        agent_mock[0].data["dna"]
        == "Use of Outdated Vulnerable Component: lodash@4.7.11"
    )
    assert agent_mock[0].data["risk_rating"] == "CRITICAL"
    assert (
        """- [CVE-2018-3721](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2018-3721) : Versions of `lodash` before 4.17.5 are vulnerable to prototype pollution. 

The vulnerable functions are 'defaultsDeep', 'merge', and 'mergeWith' which allow a malicious user to modify the prototype of `Object` via `__proto__` causing the addition or modification of an existing property that will exist on all objects.


"""
    ) in agent_mock[0].data["technical_detail"]


def testAgentOSV_always_emitVulnWithValidTechnicalDetail(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    osv_api_output_opencv600_npm: dict[str, Any],
) -> None:
    """Ensure that the agent always emits a vulnerability with a valid technical detail."""
    # The recorded npm-scoped response keeps this test deterministic: the
    # live catalog evolves (new advisories, edited records), and the exact
    # recommendation and technical-detail expectations below pin the
    # behaviour, not the API's data on the day CI runs.
    mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api",
        return_value=osv_api_output_opencv600_npm,
    )
    selector = "v3.fingerprint.file.library"
    msg_data = {
        "library_name": "opencv",
        "library_version": "6.0.0",
        "library_type": "JAVASCRIPT_LIBRARY",
    }
    msg = message.Message.from_data(selector, data=msg_data)

    test_agent.process(msg)

    assert len(agent_mock) == 1
    assert (
        agent_mock[0].data["title"]
        == "Use of Outdated Vulnerable Component: opencv@6.0.0: CVE-2019-10061"
    )
    assert (
        agent_mock[0].data["dna"]
        == "Use of Outdated Vulnerable Component: opencv@6.0.0"
    )
    assert agent_mock[0].data["risk_rating"] == "CRITICAL"
    assert (
        """- [CVE-2019-10061](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2019-10061) : utils/find-opencv.js in node-opencv (aka OpenCV bindings for Node.js) prior to 6.1.0 is vulnerable to Command Injection. It does not validate user input allowing attackers to execute arbitrary commands.\n"""
        in agent_mock[0].data["technical_detail"]
    )
    assert (
        """- GHSA-f698-m2v9-5fh3 : Versions of `opencv`prior to 6.1.0 are vulnerable to Command Injection. The utils/ script find-opencv.js does not validate user input allowing attackers to execute arbitrary commands.\n\n\nRecommendation: Upgrade to version 6.1.0.\n\n"""
        in agent_mock[0].data["technical_detail"]
    )
    assert (
        agent_mock[0].data["recommendation"]
        == "We recommend updating `opencv` to a version greater than or equal to `6.1.0`."
    )


def testAgentOSV_whenRiskInvalid_defaultToPotentially(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    osv_api_output_risk_invalid: dict[str, Any],
) -> None:
    """Ensure that the agent does not crash when the risk is invalid and default to potentially."""
    mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api",
        return_value=osv_api_output_risk_invalid,
    )
    selector = "v3.fingerprint.file.library"
    msg_data = {"library_name": "lodash", "library_version": "4.7.11"}
    msg = message.Message.from_data(selector, data=msg_data)

    test_agent.process(msg)

    assert all(
        agent_mock[i].data["risk_rating"] == "POTENTIALLY"
        for i in range(len(agent_mock))
    )


def testAgentOSV_whenUnicodeDecodeError_shouldNotCrash(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    scan_message_file: message.Message,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure that the agent does not crash when a UnicodeDecodeError is raised."""
    mocker.patch(
        "subprocess.run", side_effect=UnicodeDecodeError("utf-8", b"", 0, 1, "")
    )

    test_agent.process(scan_message_file)

    assert len(agent_mock) == 0


def testAgentOSV_whenNoFindingsFromTheApi_returnsNoVulnz(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> None:
    """Ensure that the agent does not detect vulnerabilities if the api returns no findings."""
    selector = "v3.fingerprint.file.library"
    msg_data = {"library_name": "imaginary-library-name", "library_version": "0.1.0"}
    msg = message.Message.from_data(selector, data=msg_data)

    test_agent.process(msg)

    assert len(agent_mock) == 0


def testAgentOSV_whenFingerprintVersionIsBareInteger_skipsOsvQuery(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """A bare-integer version token such as `22509` is rejected before OSV query.

    Regression test for the angular@22509 finding (CVE-2022-25844): the file
    fingerprint agent parsed the non-version numeric token ``22509`` out of an
    ``index.html`` and forwarded it as the Angular version. The OSV agent must
    not resolve such a version against the OSV API, whose version-range
    matching would otherwise report a CVE the installation does not carry.
    """
    query_osv_api = mocker.patch("agent.api_manager.osv_service_api.query_osv_api")
    selector = "v3.fingerprint.file.library"
    msg_data = {
        "library_name": "angular",
        "library_version": "22509",
        "library_type": "JAVASCRIPT_LIBRARY",
    }
    msg = message.Message.from_data(selector, data=msg_data)

    test_agent.process(msg)

    assert len(agent_mock) == 0
    assert query_osv_api.called is False


@pytest.mark.parametrize(
    "version",
    [
        "22509",
        ".",
        "RELEASE",
        "latest",
        "abc.1",
        "1..0",
        ".0",
        "1",
        "10",
        "1_0_1",
        "1.0.0-",
        "",
    ],
)
def testIsValidVersion_whenNotAVersion_returnsFalse(version: str) -> None:
    """Non-version strings do not pass the fingerprint version validation."""
    assert osv_agent._is_valid_version(version) is False


@pytest.mark.parametrize(
    "version",
    [
        "1.8.2",
        "4.7.11",
        "6.0.0",
        "3.4.0",
        "6.5.0",
        "4.9.0",
        "0.1.0",
        "3.4.6-6.el8",
        "3.5.1+dfsg-1",
        "7.26-1",
        "1.0",
        "1.0-SNAPSHOT",
        "1.2.3-beta",
        "1.2.3-rc.1",
        "2.0.0.Final",
        "2024.1",
        "1.0.0+build.5",
        "10.24",
        "1.8",
        "1.0.0-alpha.1",
    ],
)
def testIsValidVersion_whenAVersion_returnsTrue(version: str) -> None:
    """Real version strings pass the fingerprint version validation."""
    assert osv_agent._is_valid_version(version) is True


def testAgentOSV_whenPathInMessage_technicalDetailShouldIncludeIt(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    osv_api_output_opencv340: dict[str, Any],
) -> None:
    """Ensure that the technical detail includes the path when it's provided in the message."""
    # The recorded ecosystem-less response (27 records: npm, Debian,
    # AlmaLinux, Ubuntu, Mageia, openSUSE) keeps this test deterministic —
    # the live catalog evolves, and the exact recommendation below pins the
    # distribution-namespace skip's behaviour rather than OSV's data on the
    # day CI runs.
    mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api",
        return_value=osv_api_output_opencv340,
    )
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="CRITICAL", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )
    selector = "v3.fingerprint.file.library"
    msg_data = {
        "library_name": "opencv",
        "library_version": "3.4.0",
        "path": "`lib/arm64-v8a/libBlinkID.so`",
    }
    msg = message.Message.from_data(selector, data=msg_data)

    test_agent.process(msg)

    assert len(agent_mock) == 1
    assert (
        agent_mock[0].data["title"]
        == "Use of Outdated Vulnerable Component: opencv@3.4.0: CVE-2023-4863, CVE-2023-2618, CVE-2023-2617, "
        "CVE-2019-9423, CVE-2019-5064, CVE-2019-5063, CVE-2019-19624, CVE-2019-16249, CVE-2019-15939, CVE-2019-14493"
    )
    assert (
        agent_mock[0].data["dna"]
        == "Use of Outdated Vulnerable Component: opencv@3.4.0: `lib/arm64-v8a/libBlinkID.so`"
    )
    assert agent_mock[0].data["risk_rating"] == "CRITICAL"
    assert agent_mock[0].data["description"] == (
        "Dependency `opencv` with version `3.4.0` has a security issue.\nThe issue is identified by CVEs: `"
        "CVE-2023-4863, CVE-2023-2618, CVE-2023-2617, CVE-2019-9423, CVE-2019-5064, CVE-2019-5063, "
        "CVE-2019-19624, CVE-2019-16249, CVE-2019-15939, CVE-2019-14493, CVE-2019-14492, CVE-2019-14491, "
        "CVE-2019-10061, CVE-2018-7714, CVE-2018-7713, CVE-2018-7712, CVE-2017-18009`."
    )
    # The live OSV advisory for CVE-2019-10061 (node-opencv) fixes the
    # command injection in 6.1.0 and the detected 3.4.0 is inside the
    # affected interval [0, 6.1.0), so the recommendation names that fix.
    # The previous expectation ("latest available version") documented the
    # crash-to-empty defect: the ecosystem-less query returns distro records
    # whose affected[0] fixed versions are distro-format strings (e.g.
    # 3.4.6-6.el8), the old first-entry reader collected those, and the
    # old max() crashed on them, wiping the recommendation for every CVE.
    assert (
        agent_mock[0].data["recommendation"]
        == "We recommend updating `opencv` to a version greater than or equal to `6.1.0`."
    )


def testAgentOSV_whenElfLibraryFingerprintMessage_shouldExcludeNpmEcosystemVulnz(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    elf_library_fingerprint_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """For fingerprints of elf or macho files, we do not know the corresponding osv ecosystem.
    We use a list of accepted ecosystems.
    This unit test ensures no vulnz of excluded ecosystems are reported.
    """
    mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api",
        return_value={
            "vulns": [
                {
                    "id": "GHSA-0000-0000-0000",
                    "aliases": ["CVE-2023-0001"],
                    "affected": [{"package": {"ecosystem": "npm", "name": "opencv"}}],
                }
            ]
        },
    )
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )

    test_agent.process(elf_library_fingerprint_msg)

    assert len(agent_mock) == 0


def testAgentOSV_whenAndroidLibraryFingerprintMessage_shouldEmitVulnWithVulnLocation(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    android_library_finger_print: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """A library found in an Android store application is reported on that application."""
    mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api",
        return_value={
            "vulns": [
                {
                    "id": "ALPINE-CVE-2023-0001",
                    "upstream": ["CVE-2023-0001"],
                    "affected": [
                        {"package": {"ecosystem": "Alpine:v3.16", "name": "opencv"}}
                    ],
                }
            ]
        },
    )
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )

    test_agent.process(android_library_finger_print)

    assert len(agent_mock) == 1
    assert "CVE-2023-0001" in agent_mock[0].data["title"]
    assert agent_mock[0].data["vulnerability_location"]["android_store"] == {
        "package_name": android_library_finger_print.data["package_name"]
    }


def testAgentOSV_whenUpperCaseApiEmptyLowerIsNot_returnsVulnz(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure that the agent does detect vulnerabilities if the api returns no findings for Uppercase packages but returns findings for lowercase."""
    selector = "v3.fingerprint.file.library"
    msg_data = {
        "library_name": "Wordpress",
        "library_version": "6.5.0",
    }
    api_result = {
        "vulns": [
            {
                "aliases": ["CVE-2024-31111"],
                "database_specific": {"severity": "MODERATE"},
                "details": "WordPress test vulnerability.",
                "summary": "WordPress test vulnerability",
                "severity": [],
                "references": [],
            }
        ]
    }
    query_osv_mock = mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api",
        side_effect=[{}, api_result],
    )
    msg = message.Message.from_data(selector, data=msg_data)

    test_agent.process(msg)

    assert query_osv_mock.call_count == 2
    assert query_osv_mock.call_args_list[0].kwargs == {
        "package_name": "Wordpress",
        "version": "6.5.0",
        "ecosystem": None,
    }
    assert query_osv_mock.call_args_list[1].kwargs == {
        "package_name": "wordpress",
        "version": "6.5.0",
        "ecosystem": None,
    }
    assert len(agent_mock) == 1
    assert (
        agent_mock[0].data["title"]
        == "Use of Outdated Vulnerable Component: Wordpress@6.5.0: CVE-2024-31111"
    )
    assert (
        agent_mock[0].data["dna"]
        == "Use of Outdated Vulnerable Component: Wordpress@6.5.0"
    )
    assert agent_mock[0].data["risk_rating"] == "MEDIUM"
    assert "WordPress test vulnerability." in agent_mock[0].data["technical_detail"]
    assert agent_mock[0].data["description"] == (
        "Dependency `Wordpress` with version `6.5.0` has a security issue.\n"
        "The issue is identified by CVEs: `CVE-2024-31111`."
    )


def testAgentOSV_whenIosMetadataWithBundleId_prepareVulnerabilityLocation(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    fake_osv_output: str,
    osv_output_as_dict: dict[str, str],
) -> None:
    """Ensure that the agent prepares the vulnerability location correctly when ios_metadata is present."""
    cve_data = cve_service_api.CVE(
        risk="HIGH",
        description="description",
        fixed_version="2",
        cvss_v3_vector=None,
    )
    mocker.patch("agent.osv_agent._run_command", return_value=fake_osv_output)
    mocker.patch(
        "agent.osv_output_handler.read_output_file_as_dict",
        return_value=osv_output_as_dict,
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)
    mocker.patch("agent.osv_output_handler.calculate_risk_rating", return_value="HIGH")
    selector = "v3.asset.file"
    msg_data = {
        "content": b"some file content",
        "path": "/tmp/path/requirements.txt",
        "ios_metadata": {"bundle_id": "com.example.app"},
    }
    msg = message.Message.from_data(selector, data=msg_data)

    test_agent.process(msg)

    assert len(agent_mock) > 0
    assert agent_mock[0].data.get("vulnerability_location") is not None
    assert (
        agent_mock[0]
        .data.get("vulnerability_location", {})
        .get("ios_store", {})
        .get("bundle_id")
        == "com.example.app"
    )
    assert (
        agent_mock[0]
        .data.get("vulnerability_location", {})
        .get("metadata", [{}])[0]
        .get("type")
        == "FILE_PATH"
    )
    assert (
        agent_mock[0]
        .data.get("vulnerability_location", {})
        .get("metadata", [{}])[0]
        .get("value")
        == "/tmp/path/requirements.txt"
    )


def testAgentOSV_whenAndroidMetadataWithPackageName_prepareVulnerabilityLocation(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    fake_osv_output: str,
    osv_output_as_dict: dict[str, str],
) -> None:
    """Ensure that the agent prepares the vulnerability location correctly when android_metadata is present."""
    cve_data = cve_service_api.CVE(
        risk="HIGH",
        description="description",
        fixed_version="2",
        cvss_v3_vector=None,
    )
    mocker.patch("agent.osv_agent._run_command", return_value=fake_osv_output)
    mocker.patch(
        "agent.osv_output_handler.read_output_file_as_dict",
        return_value=osv_output_as_dict,
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)
    mocker.patch("agent.osv_output_handler.calculate_risk_rating", return_value="HIGH")
    selector = "v3.asset.file"
    msg_data = {
        "content": b"some file content",
        "path": "/tmp/path/requirements.txt",
        "android_metadata": {"package_name": "com.example.app"},
    }
    msg = message.Message.from_data(selector, data=msg_data)

    test_agent.process(msg)

    assert len(agent_mock) > 0
    assert agent_mock[0].data.get("vulnerability_location") is not None
    assert (
        agent_mock[0]
        .data.get("vulnerability_location", {})
        .get("android_store", {})
        .get("package_name")
        == "com.example.app"
    )
    assert (
        agent_mock[0]
        .data.get("vulnerability_location", {})
        .get("metadata", [{}])[0]
        .get("type")
        == "FILE_PATH"
    )
    assert (
        agent_mock[0]
        .data.get("vulnerability_location", {})
        .get("metadata", [{}])[0]
        .get("value")
        == "/tmp/path/requirements.txt"
    )


def testRunOsvDirectory_whenGoModFile_scansDirectory(
    mocker: plugin.MockerFixture,
    fake_go_osv_output: str,
    tmp_path: Any,
) -> None:
    """Unit test for _run_osv_directory function with go.mod file."""
    workspace_dir = tmp_path / "workspace"
    workspace_dir.mkdir()
    go_mod_path = str(workspace_dir / "go.mod")
    go_mod_content = b"module example.com/myapp\n\ngo 1.21\n"

    mock_subprocess = mocker.Mock()
    mock_subprocess.stdout = fake_go_osv_output
    mock_subprocess_run = mocker.patch("subprocess.run", return_value=mock_subprocess)
    mocker.patch("agent.hotpatch.hotpatch", return_value=("go.mod", go_mod_content))

    result = osv_agent._run_osv_directory(go_mod_path, go_mod_content)

    assert result is not None
    assert result == fake_go_osv_output
    assert mock_subprocess_run.call_count == 1
    call_args = mock_subprocess_run.call_args
    assert call_args[0][0][0] == "/usr/local/bin/osv-scanner"
    assert call_args[0][0][1] == "--format"
    assert call_args[0][0][2] == "json"
    assert str(workspace_dir) in call_args[0][0][3]


def testRunOsvDirectory_whenSubprocessFails_returnsNone(
    mocker: plugin.MockerFixture,
    tmp_path: Any,
) -> None:
    """Unit test for _run_osv_directory when subprocess fails."""
    workspace_dir = tmp_path / "workspace"
    workspace_dir.mkdir()
    go_mod_path = str(workspace_dir / "go.mod")
    go_mod_content = b"module example.com/myapp\n"

    mock_subprocess = mocker.Mock()
    mock_subprocess.stdout = '{"results": []}'
    mocker.patch("subprocess.run", return_value=mock_subprocess)
    mocker.patch("agent.hotpatch.hotpatch", return_value=("go.mod", go_mod_content))

    result = osv_agent._run_osv_directory(go_mod_path, go_mod_content)

    assert result is None


def testRunOsvDirectory_whenExceptionOccurs_returnsNone(
    mocker: plugin.MockerFixture,
    tmp_path: Any,
) -> None:
    workspace_dir = tmp_path / "workspace"
    workspace_dir.mkdir()
    go_mod_path = str(workspace_dir / "go.mod")
    go_mod_content = b"module example.com/myapp\n"

    mocker.patch("subprocess.run", side_effect=OSError("Test error"))
    mocker.patch("agent.hotpatch.hotpatch", return_value=("go.mod", go_mod_content))

    result = osv_agent._run_osv_directory(go_mod_path, go_mod_content)

    assert result is None


def testAgentOSV_whenGoModFile_usesDirectoryScanning(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    go_mod_file_message: message.Message,
    mocker: plugin.MockerFixture,
    fake_go_osv_output: str,
) -> None:
    """Unit test for OSV agent processing go.mod file using directory scanning."""
    vuln_data = osv_output_handler.VulnData(
        package_name="github.com/gin-gonic/gin",
        package_version="1.9.0",
        risk="HIGH",
        description="Test vulnerability in gin",
        summary="Test vulnerability",
        fixed_version="1.9.1",
        cvss_v3_vector=None,
        references=[],
        cves=["CVE-2024-1234"],
    )

    directory_scan_mock = mocker.patch(
        "agent.osv_agent._run_osv_directory", return_value=fake_go_osv_output
    )
    mocker.patch(
        "agent.osv_output_handler.parse_osv_output",
        return_value=[vuln_data],
    )
    mocker.patch("agent.osv_output_handler.calculate_risk_rating", return_value="HIGH")

    test_agent.process(go_mod_file_message)

    assert directory_scan_mock.call_count == 1
    call_args = directory_scan_mock.call_args
    assert "/workspace/go.mod" in call_args[0][0]
    assert b"module example.com/myapp" in call_args[0][1]


def testAgentOSV_whenGoSumFile_usesDirectoryScanning(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    go_sum_file_message: message.Message,
    mocker: plugin.MockerFixture,
    fake_go_osv_output: str,
) -> None:
    """Unit test for OSV agent processing go.sum file using directory scanning."""
    vuln_data = osv_output_handler.VulnData(
        package_name="github.com/gin-gonic/gin",
        package_version="1.9.0",
        risk="HIGH",
        description="Test vulnerability in gin",
        summary="Test vulnerability",
        fixed_version="1.9.1",
        cvss_v3_vector=None,
        references=[],
        cves=["CVE-2024-1234"],
    )

    directory_scan_mock = mocker.patch(
        "agent.osv_agent._run_osv_directory", return_value=fake_go_osv_output
    )
    mocker.patch(
        "agent.osv_output_handler.parse_osv_output",
        return_value=[vuln_data],
    )
    mocker.patch("agent.osv_output_handler.calculate_risk_rating", return_value="HIGH")

    test_agent.process(go_sum_file_message)

    assert directory_scan_mock.call_count == 1
    call_args = directory_scan_mock.call_args
    assert "/workspace/go.sum" in call_args[0][0]


def testAgentOSV_whenGoModFileWithNoVulnerabilities_doesNotEmit(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    go_mod_file_message: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unit test for OSV agent when go.mod scan finds no vulnerabilities."""
    mocker.patch("agent.osv_agent._run_osv_directory", return_value='{"results": []}')
    mocker.patch(
        "agent.osv_output_handler.parse_osv_output",
        return_value=[],
    )

    test_agent.process(go_mod_file_message)

    assert len(agent_mock) == 0


def testAgentOSV_whenGoModFileScanFails_doesNotEmit(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    go_mod_file_message: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unit test for OSV agent when go.mod scan fails."""
    mocker.patch("agent.osv_agent._run_osv_directory", return_value=None)

    test_agent.process(go_mod_file_message)

    assert len(agent_mock) == 0


def testAgentOSV_whenRepositoryAsset_shouldScanSharedVolumeAndEmitVuln(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    repository_asset_message: message.Message,
    mocker: plugin.MockerFixture,
    tmp_path: Any,
) -> None:
    """Ensure repository assets are scanned from shared volume and vulnerabilities are emitted."""
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    asset_dir = utils.construct_repository_asset_directory_name(
        "https://github.com/org/repo.git",
        "a1a10cdbc6551ba359169a3033f193b7f8c1b95d",
    )
    lockfile_path = shared_code_path / asset_dir / "package-lock.json"
    lockfile_path.parent.mkdir(parents=True)
    lockfile_path.write_text('{"name": "demo"}', encoding="utf-8")

    vuln_data = osv_output_handler.VulnData(
        package_name="lodash",
        package_version="4.7.11",
        risk="HIGH",
        description="Test vulnerability",
        summary="Test vulnerability",
        fixed_version="4.17.21",
        cvss_v3_vector=None,
        references=[],
        cves=["CVE-2024-1234"],
    )

    mocker.patch("agent.osv_agent.ASSETS_CODE_PATH", str(shared_code_path))
    scan_mock = mocker.patch(
        "agent.osv_agent._run_osv", return_value='{"results":[{}]}'
    )
    mocker.patch("agent.osv_output_handler.parse_osv_output", return_value=[vuln_data])

    test_agent.process(repository_asset_message)

    assert scan_mock.call_count == 1
    assert len(agent_mock) == 1
    assert (
        agent_mock[0].data["vulnerability_location"]["repository"]["repository_url"]
        == "https://github.com/org/repo.git"
    )
    assert (
        agent_mock[0].data["vulnerability_location"]["repository"]["commit_hash"]
        == "a1a10cdbc6551ba359169a3033f193b7f8c1b95d"
    )
    assert (
        agent_mock[0].data["vulnerability_location"]["repository"]["provider"]
        == "GITHUB"
    )
    assert (
        agent_mock[0].data["vulnerability_location"]["metadata"][0]["type"]
        == "FILE_PATH"
    )
    assert (
        agent_mock[0].data["vulnerability_location"]["metadata"][0]["value"]
        == "package-lock.json"
    )
    assert agent_mock[0].data["dna"].endswith(": package-lock.json")


def testAgentOSV_whenNvdReadTimesOut_shouldStillEmitVulnsOfEveryRepositoryFile(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    repository_asset_message: message.Message,
    mocker: plugin.MockerFixture,
    requests_mock: rq_mock.mocker.Mocker,
    tmp_path: pathlib.Path,
) -> None:
    """An NVD read timeout must not lose the vulnerabilities of the file nor skip the files after it."""
    asset_path = tmp_path / utils.construct_repository_asset_directory_name(
        "https://github.com/org/repo.git",
        "a1a10cdbc6551ba359169a3033f193b7f8c1b95d",
    )
    for directory in ("backend", "frontend"):
        (asset_path / directory).mkdir(parents=True)
        (asset_path / directory / "package-lock.json").write_text(
            "{}", encoding="utf-8"
        )
    osv_output = {
        "results": [
            {
                "source": {"path": "package-lock.json", "type": "lockfile"},
                "packages": [
                    {
                        "package": {"name": "lodash", "version": "4.7.11"},
                        "vulnerabilities": [
                            {"id": "GHSA-1", "aliases": ["CVE-2024-1234"]}
                        ],
                    }
                ],
            }
        ]
    }
    mocker.patch("agent.osv_agent.ASSETS_CODE_PATH", str(tmp_path))
    mocker.patch("agent.osv_agent._run_osv", return_value=json.dumps(osv_output))
    mocker.patch("time.sleep")
    requests_mock.get(
        re.compile("https://services.nvd.nist.gov/.*"), exc=requests.ReadTimeout
    )

    test_agent.process(repository_asset_message)

    assert len(agent_mock) == 2
    assert {
        vulnerability.data["vulnerability_location"]["metadata"][0]["value"]
        for vulnerability in agent_mock
    } == {"backend/package-lock.json", "frontend/package-lock.json"}
    assert all(
        vulnerability.data["risk_rating"] == "POTENTIALLY"
        for vulnerability in agent_mock
    )


def testAgentOSV_whenRepositoryArchiveAsset_shouldScanSharedVolumeAndEmitVuln(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    repository_archive_asset_message: message.Message,
    mocker: plugin.MockerFixture,
    tmp_path: Any,
) -> None:
    """Ensure repository archive assets are scanned from the shared volume and located by their content url."""
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    asset_dir = utils.construct_repository_archive_asset_directory_name(
        "https://example.com/uploads/cc3714/archive/main.zip"
    )
    lockfile_path = shared_code_path / asset_dir / "package-lock.json"
    lockfile_path.parent.mkdir(parents=True)
    lockfile_path.write_text('{"name": "demo"}', encoding="utf-8")
    vuln_data = osv_output_handler.VulnData(
        package_name="lodash",
        package_version="4.7.11",
        risk="HIGH",
        description="Test vulnerability",
        summary="Test vulnerability",
        fixed_version="4.17.21",
        cvss_v3_vector=None,
        references=[],
        cves=["CVE-2024-1234"],
    )
    mocker.patch("agent.osv_agent.ASSETS_CODE_PATH", str(shared_code_path))
    scan_mock = mocker.patch(
        "agent.osv_agent._run_osv", return_value='{"results":[{}]}'
    )
    mocker.patch("agent.osv_output_handler.parse_osv_output", return_value=[vuln_data])

    test_agent.process(repository_archive_asset_message)

    assert scan_mock.call_count == 1
    assert len(agent_mock) == 1
    assert agent_mock[0].data["vulnerability_location"]["repository_archive"] == {
        "content_url": "https://example.com/uploads/cc3714/archive/main.zip"
    }
    assert agent_mock[0].data["vulnerability_location"].get("repository") is None
    assert (
        agent_mock[0].data["vulnerability_location"]["metadata"][0]["type"]
        == "FILE_PATH"
    )
    assert (
        agent_mock[0].data["vulnerability_location"]["metadata"][0]["value"]
        == "package-lock.json"
    )
    assert agent_mock[0].data["dna"].endswith(": package-lock.json")


def testAgentOSV_whenRepositoryArchiveAssetWithoutContentUrl_shouldNotScan(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    repository_archive_asset_message_without_content_url: message.Message,
    mocker: plugin.MockerFixture,
    tmp_path: Any,
) -> None:
    """A repository archive without a content url cannot identify the asset and is skipped."""
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    lockfile_path = shared_code_path / "package-lock.json"
    lockfile_path.write_text('{"name": "demo"}', encoding="utf-8")
    mocker.patch("agent.osv_agent.ASSETS_CODE_PATH", str(shared_code_path))
    scan_mock = mocker.patch("agent.osv_agent._run_osv")

    test_agent.process(repository_archive_asset_message_without_content_url)

    scan_mock.assert_not_called()
    assert len(agent_mock) == 0


def testAgentOSV_whenRepositoryAssetMissingProvider_shouldDefaultToGit(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: Any,
) -> None:
    """Ensure repository assets missing a provider default to GIT."""
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    asset_dir = utils.construct_repository_asset_directory_name(
        "https://github.com/org/repo.git",
        "a1a10cdbc6551ba359169a3033f193b7f8c1b95d",
    )
    lockfile_path = shared_code_path / asset_dir / "package-lock.json"
    lockfile_path.parent.mkdir(parents=True)
    lockfile_path.write_text('{"name": "demo"}', encoding="utf-8")

    vuln_data = osv_output_handler.VulnData(
        package_name="lodash",
        package_version="4.7.11",
        risk="HIGH",
        description="Test vulnerability",
        summary="Test vulnerability",
        fixed_version="4.17.21",
        cvss_v3_vector=None,
        references=[],
        cves=["CVE-2024-1234"],
    )

    mocker.patch("agent.osv_agent.ASSETS_CODE_PATH", str(shared_code_path))
    mocker.patch("agent.osv_agent._run_osv", return_value='{"results":[{}]}')
    mocker.patch("agent.osv_output_handler.parse_osv_output", return_value=[vuln_data])

    msg_data = {
        "repository_url": "https://github.com/org/repo.git",
        "commit_hash": "a1a10cdbc6551ba359169a3033f193b7f8c1b95d",
    }
    missing_provider_msg = message.Message.from_data(
        "v3.asset.repository", data=msg_data
    )

    test_agent.process(missing_provider_msg)

    assert len(agent_mock) == 1
    assert (
        agent_mock[0].data["vulnerability_location"]["repository"]["provider"] == "GIT"
    )


def testAgentOSV_whenRepositoryVolumeMissing_shouldNotCrash(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    repository_asset_message: message.Message,
    mocker: plugin.MockerFixture,
    tmp_path: Any,
) -> None:
    """Ensure missing repository shared volume does not crash agent processing."""
    missing_shared_path = tmp_path / "missing-code"
    mocker.patch("agent.osv_agent.ASSETS_CODE_PATH", str(missing_shared_path))

    test_agent.process(repository_asset_message)

    assert len(agent_mock) == 0


def testRunOsvExistingDirectory_whenGoModExists_scansParentDirectory(
    mocker: plugin.MockerFixture,
    fake_go_osv_output: str,
    tmp_path: Any,
) -> None:
    """Unit test for _run_osv_existing_directory with a go.mod path."""
    workspace_dir = tmp_path / "workspace"
    workspace_dir.mkdir()
    go_mod_path = workspace_dir / "go.mod"
    go_mod_path.write_text("module example.com/myapp\n", encoding="utf-8")

    mock_subprocess = mocker.Mock()
    mock_subprocess.stdout = fake_go_osv_output
    mock_subprocess_run = mocker.patch("subprocess.run", return_value=mock_subprocess)

    result = osv_agent._run_osv_existing_directory(str(go_mod_path))

    assert result == fake_go_osv_output
    assert mock_subprocess_run.call_count == 1
    call_args = mock_subprocess_run.call_args
    assert call_args[0][0][0] == "/usr/local/bin/osv-scanner"
    assert call_args[0][0][1] == "--format"
    assert call_args[0][0][2] == "json"
    assert str(workspace_dir) in call_args[0][0][3]


def testAgentOSV_whenRepositoryAssetHasGoMod_usesExistingDirectoryScan(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    repository_asset_message: message.Message,
    mocker: plugin.MockerFixture,
    tmp_path: Any,
) -> None:
    """Ensure repository go.mod uses existing-directory scan rather than write-and-scan."""
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    asset_dir = utils.construct_repository_asset_directory_name(
        "https://github.com/org/repo.git",
        "a1a10cdbc6551ba359169a3033f193b7f8c1b95d",
    )
    repo_dir = shared_code_path / asset_dir
    repo_dir.mkdir()
    (repo_dir / "go.mod").write_text("module example.com/myapp\n", encoding="utf-8")

    vuln_data = osv_output_handler.VulnData(
        package_name="github.com/gin-gonic/gin",
        package_version="1.9.0",
        risk="HIGH",
        description="Test vulnerability in gin",
        summary="Test vulnerability",
        fixed_version="1.9.1",
        cvss_v3_vector=None,
        references=[],
        cves=["CVE-2024-1234"],
    )

    mocker.patch("agent.osv_agent.ASSETS_CODE_PATH", str(shared_code_path))
    existing_scan_mock = mocker.patch(
        "agent.osv_agent._run_osv_existing_directory", return_value='{"results":[{}]}'
    )
    directory_scan_mock = mocker.patch("agent.osv_agent._run_osv_directory")
    mocker.patch("agent.osv_output_handler.parse_osv_output", return_value=[vuln_data])

    test_agent.process(repository_asset_message)

    assert existing_scan_mock.call_count == 1
    assert directory_scan_mock.call_count == 0
    assert len(agent_mock) == 1


def testAgentOSV_whenRepositoryAssetHasBlacklistedDir_skipsNestedLockfiles(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    repository_asset_message: message.Message,
    mocker: plugin.MockerFixture,
    tmp_path: Any,
) -> None:
    """Ensure lockfiles under blacklisted dirs are ignored during repository scan."""
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    asset_dir = utils.construct_repository_asset_directory_name(
        "https://github.com/org/repo.git",
        "a1a10cdbc6551ba359169a3033f193b7f8c1b95d",
    )
    repo_dir = shared_code_path / asset_dir
    repo_dir.mkdir()

    (repo_dir / "package-lock.json").write_text("{}", encoding="utf-8")
    blacklisted_dir = repo_dir / "node_modules"
    blacklisted_dir.mkdir()
    (blacklisted_dir / "package-lock.json").write_text("{}", encoding="utf-8")

    vuln_data = osv_output_handler.VulnData(
        package_name="lodash",
        package_version="4.7.11",
        risk="HIGH",
        description="Test vulnerability",
        summary="Test vulnerability",
        fixed_version="4.17.21",
        cvss_v3_vector=None,
        references=[],
        cves=["CVE-2024-1234"],
    )

    mocker.patch("agent.osv_agent.ASSETS_CODE_PATH", str(shared_code_path))
    scan_mock = mocker.patch(
        "agent.osv_agent._run_osv", return_value='{"results":[{}]}'
    )
    mocker.patch("agent.osv_output_handler.parse_osv_output", return_value=[vuln_data])

    test_agent.process(repository_asset_message)

    assert scan_mock.call_count == 1
    assert len(agent_mock) == 1
    assert (
        agent_mock[0].data["vulnerability_location"]["metadata"][0]["value"]
        == "package-lock.json"
    )


def testProcess_whenRepositoryAsset_shouldScanAssetDirectory(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    repository_asset_message: message.Message,
    mocker: plugin.MockerFixture,
    tmp_path: Any,
) -> None:
    """Ensure repository assets are scanned in their extracted asset directory."""
    del agent_mock
    del agent_persist_mock
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    asset_dir = utils.construct_repository_asset_directory_name(
        "https://github.com/org/repo.git",
        "a1a10cdbc6551ba359169a3033f193b7f8c1b95d",
    )
    repo_dir = shared_code_path / asset_dir
    repo_dir.mkdir()
    (repo_dir / "package-lock.json").write_text("{}", encoding="utf-8")

    scan_mock = mocker.patch("agent.osv_agent._run_osv", return_value='{"results":[]}')
    mocker.patch("agent.osv_agent.ASSETS_CODE_PATH", str(shared_code_path))

    test_agent.process(repository_asset_message)

    assert scan_mock.call_count == 1
    assert scan_mock.call_args.args[0] == "package-lock.json"
    assert scan_mock.call_args.args[1] == b"{}"


def testProcess_whenRepositoryArchiveAsset_shouldScanAssetDirectory(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: Any,
) -> None:
    """Ensure repository archive assets are scanned in their extracted asset directory."""
    del agent_mock
    del agent_persist_mock
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    content_url = "https://example.com/uploads/cc3714/archive/main.zip"
    archive_message = message.Message.from_data(
        "v3.asset.file.repository_archive",
        data={"content_url": content_url, "path": "repo-main.zip"},
    )
    asset_dir = utils.construct_repository_archive_asset_directory_name(content_url)
    archive_dir = shared_code_path / asset_dir
    archive_dir.mkdir()
    (archive_dir / "package-lock.json").write_text("{}", encoding="utf-8")

    scan_mock = mocker.patch("agent.osv_agent._run_osv", return_value='{"results":[]}')
    mocker.patch("agent.osv_agent.ASSETS_CODE_PATH", str(shared_code_path))

    test_agent.process(archive_message)

    assert scan_mock.call_count == 1
    assert scan_mock.call_args.args[0] == "package-lock.json"
    assert scan_mock.call_args.args[1] == b"{}"


def testProcess_whenRepositoryArchiveAssetWithQueryParams_ignoresQuery(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: Any,
) -> None:
    """Archive asset directory comes from the content url path, ignoring query parameters."""
    del agent_mock
    del agent_persist_mock
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    content_url = (
        "https://example.com/uploads/cc3714/archive/main.zip?token=secret&expires=1"
    )
    archive_message = message.Message.from_data(
        "v3.asset.file.repository_archive",
        data={"content_url": content_url, "path": "repo-main.zip"},
    )
    asset_dir = utils.construct_repository_archive_asset_directory_name(content_url)
    archive_dir = shared_code_path / asset_dir
    archive_dir.mkdir()
    (archive_dir / "package-lock.json").write_text("{}", encoding="utf-8")

    scan_mock = mocker.patch("agent.osv_agent._run_osv", return_value='{"results":[]}')
    mocker.patch("agent.osv_agent.ASSETS_CODE_PATH", str(shared_code_path))

    test_agent.process(archive_message)

    assert scan_mock.call_count == 1
    assert scan_mock.call_args.args[1] == b"{}"


def testProcess_whenRepositoryAssetDirectoryEscapesAssetsCodePath_shouldNotScan(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: Any,
) -> None:
    """Repository asset directories outside /code are rejected before scanning."""
    del agent_mock
    del agent_persist_mock
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    escape_message = message.Message.from_data(
        "v3.asset.repository",
        data={
            "repository_url": "https://github.com/org/repo.git",
            "commit_hash": "../secret",
            "provider": "GITHUB",
        },
    )

    scan_mock = mocker.patch("agent.osv_agent._run_osv")
    mocker.patch("agent.osv_agent.ASSETS_CODE_PATH", str(shared_code_path))

    test_agent.process(escape_message)

    scan_mock.assert_not_called()


def testProcess_whenRepositoryArchiveAssetDirectoryEscapesAssetsCodePath_shouldNotScan(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: Any,
) -> None:
    """Repository archive asset directories outside /code are rejected before scanning."""
    del agent_mock
    del agent_persist_mock
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    escape_message = message.Message.from_data(
        "v3.asset.file.repository_archive",
        data={
            "content_url": "https://example.com/uploads/..",
            "path": "repo-main.zip",
        },
    )

    scan_mock = mocker.patch("agent.osv_agent._run_osv")
    mocker.patch("agent.osv_agent.ASSETS_CODE_PATH", str(shared_code_path))

    test_agent.process(escape_message)

    scan_mock.assert_not_called()


def testProcess_whenRepositoryArchiveAssetUrlHasNoUploadsSegment_shouldNotScan(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: Any,
) -> None:
    """Repository archive URLs without `uploads/<id>` are rejected before scanning."""
    del agent_mock
    del agent_persist_mock
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    archive_message = message.Message.from_data(
        "v3.asset.file.repository_archive",
        data={
            "content_url": "https://example.com/archive/main.zip",
            "path": "repo-main.zip",
        },
    )

    scan_mock = mocker.patch("agent.osv_agent._run_osv")
    mocker.patch("agent.osv_agent.ASSETS_CODE_PATH", str(shared_code_path))

    test_agent.process(archive_message)

    scan_mock.assert_not_called()


def testProcess_whenRepositoryAssetMissingRepositoryUrl_shouldNotScan(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: Any,
) -> None:
    """A repository asset missing repository_url cannot identify the asset and is skipped."""
    del agent_mock
    del agent_persist_mock
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    (shared_code_path / "package-lock.json").write_text("{}", encoding="utf-8")
    missing_url_message = message.Message.from_data(
        "v3.asset.repository",
        data={"repository_url": "", "commit_hash": "abc123", "provider": "GITHUB"},
    )

    scan_mock = mocker.patch("agent.osv_agent._run_osv", return_value='{"results":[]}')
    mocker.patch("agent.osv_agent.ASSETS_CODE_PATH", str(shared_code_path))

    test_agent.process(missing_url_message)

    scan_mock.assert_not_called()


@pytest.mark.parametrize(
    "repository_url", ["", "/", "https://github.com/", "https://github.com/user/.git"]
)
def testProcess_whenRepositoryUrlYieldsNoRepositoryName_shouldNotScan(
    repository_url: str,
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    tmp_path: Any,
) -> None:
    """Repository URLs with no usable repository name are refused before scanning."""
    del agent_mock
    del agent_persist_mock
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    (shared_code_path / "package-lock.json").write_text("{}", encoding="utf-8")
    repository_message = message.Message.from_data(
        "v3.asset.repository",
        data={
            "repository_url": repository_url,
            "commit_hash": "abc123",
            "provider": "GITHUB",
        },
    )

    scan_mock = mocker.patch("agent.osv_agent._run_osv", return_value='{"results":[]}')
    mocker.patch("agent.osv_agent.ASSETS_CODE_PATH", str(shared_code_path))

    test_agent.process(repository_message)

    scan_mock.assert_not_called()


def testAgentOSV_whenContentUrlAndEmptyPath_shouldDownloadFileContentAndBrutForceTheFileName(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    requests_mock: rq_mock.mocker.Mocker,
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_file_content_url_empty_path: message.Message,
    mocker: plugin.MockerFixture,
    mocked_osv_scanner: Callable[..., subprocess.CompletedProcess[str]],
) -> None:
    """The runtime injects url based file assets with an empty path, the agent must not skip them."""
    cve_data = cve_service_api.CVE(
        risk="HIGH",
        description="description",
        fixed_version="2",
        cvss_v3_vector=None,
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)
    mocker.patch("subprocess.run", mocked_osv_scanner)
    mocker.patch("agent.osv_output_handler.calculate_risk_rating", return_value="HIGH")
    mocked_requests = requests_mock.get(
        "https://storage.googleapis.com/ostorlabapps/uploads/e511cdea",
        content=b"ostorlab",
    )

    test_agent.process(scan_message_file_content_url_empty_path)

    assert mocked_requests.call_count == 1
    assert len(agent_mock) == 1


def testAgentOSV_whenContentUrlBasenameIsSupportedFileName_shouldScanOnlyThatFormat(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    requests_mock: rq_mock.mocker.Mocker,
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_file_content_url_supported_name: message.Message,
    mocker: plugin.MockerFixture,
    mocked_osv_scanner: Callable[..., subprocess.CompletedProcess[str]],
) -> None:
    """When the content url points to a known dependency file, its name is used instead of brute forcing."""
    cve_data = cve_service_api.CVE(
        risk="HIGH",
        description="description",
        fixed_version="2",
        cvss_v3_vector=None,
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)
    subprocess_mock = mocker.patch("subprocess.run", side_effect=mocked_osv_scanner)
    mocker.patch("agent.osv_output_handler.calculate_risk_rating", return_value="HIGH")
    requests_mock.get(
        "https://storage.googleapis.com/ostorlabapps/uploads/package-lock.json",
        content=b"ostorlab",
    )

    test_agent.process(scan_message_file_content_url_supported_name)

    assert all(
        "package-lock.json" in call.args[0] for call in subprocess_mock.call_args_list
    )
    assert len(agent_mock) == 1


def testAgentOSV_whenV2OutputHasEmptyResultsWithExperimentalConfig_shouldNotEmitVulnerability(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """When OSV v2 returns empty results with experimental_config, no vulnerabilities should be emitted."""
    v2_empty_output = (
        '{"results": [], "experimental_config": {"licenses": {"summary": false}}}'
    )
    mocker.patch(
        "subprocess.run",
        return_value=subprocess.CompletedProcess([], 0, v2_empty_output, None),
    )

    test_agent.process(scan_message_file)

    assert len(agent_mock) == 0


def testAgentOSV_whenV1OutputHasEmptyResults_shouldNotEmitVulnerability(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """When OSV v1 returns empty results, no vulnerabilities should be emitted."""
    mocker.patch(
        "subprocess.run",
        return_value=subprocess.CompletedProcess([], 0, '{"results": []}', None),
    )

    test_agent.process(scan_message_file)

    assert len(agent_mock) == 0


def testAgentOSV_whenOutputIsMalformedJson_shouldNotEmitVulnerability(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """When OSV scanner returns malformed JSON, no vulnerabilities should be emitted."""
    mocker.patch(
        "subprocess.run",
        return_value=subprocess.CompletedProcess([], 0, "not-a-json", None),
    )

    test_agent.process(scan_message_file)

    assert len(agent_mock) == 0


def testAgentOSV_whenV2OutputHasVulnerabilities_shouldEmitVulnerability(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
    fake_osv_output: str,
    osv_output_as_dict: dict[str, Any],
) -> None:
    """When OSV v2 returns populated results alongside experimental_config, vulnerabilities should be emitted."""
    parsed = json.loads(fake_osv_output)
    parsed["experimental_config"] = {"licenses": {"summary": False}}
    v2_vuln_output = json.dumps(parsed)

    cve_data = cve_service_api.CVE(
        risk="HIGH",
        description="description",
        fixed_version="2",
        cvss_v3_vector=None,
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)
    mocker.patch("agent.osv_output_handler.calculate_risk_rating", return_value="HIGH")
    mocker.patch(
        "subprocess.run",
        return_value=subprocess.CompletedProcess([], 0, v2_vuln_output, None),
    )

    test_agent.process(scan_message_file)

    assert len(agent_mock) > 0


def testAgentOSV_whenOutputIsNullJson_shouldNotEmitVulnerability(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """When OSV scanner returns 'null' JSON, no vulnerabilities should be emitted."""
    mocker.patch(
        "subprocess.run",
        return_value=subprocess.CompletedProcess([], 0, "null", None),
    )

    test_agent.process(scan_message_file)

    assert len(agent_mock) == 0


def testAgentOSV_whenOutputIsJsonArray_shouldNotEmitVulnerability(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """When OSV scanner returns a JSON array '[]', no vulnerabilities should be emitted."""
    mocker.patch(
        "subprocess.run",
        return_value=subprocess.CompletedProcess([], 0, "[]", None),
    )

    test_agent.process(scan_message_file)

    assert len(agent_mock) == 0


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/package-lock.json",
        "https://user@example.com/package-lock.json",
    ],
    ids=["link", "link_with_userinfo"],
)
def testAgentOSV_whenLinkInScopeUrlsRegex_downloadsDependencyFile(
    url: str,
    osv_agent_with_scope_factory: Callable[[str], osv_agent.OSVAgent],
    agent_mock: list[message.Message],
    mocker: plugin.MockerFixture,
) -> None:
    """Dependency files behind links inside the URL scope are downloaded."""
    requests_get_mock = mocker.patch("agent.osv_agent.requests.get")
    requests_get_mock.return_value.text = ""
    agent = osv_agent_with_scope_factory(r"https://example\.com/.*")

    agent.process(message.Message.from_data("v3.asset.link", data={"url": url}))

    assert requests_get_mock.call_count == 1


@pytest.mark.parametrize(
    "url",
    [
        "https://out-of-scope.com/package-lock.json",
        "https://example.com@out-of-scope.com/package-lock.json",
    ],
    ids=["out_of_scope_link", "in_scope_userinfo_out_of_scope_host"],
)
def testAgentOSV_whenLinkOutOfScopeUrlsRegex_doesNotDownloadNorReport(
    url: str,
    osv_agent_with_scope_factory: Callable[[str], osv_agent.OSVAgent],
    agent_mock: list[message.Message],
    mocker: plugin.MockerFixture,
) -> None:
    """Dependency files behind links outside the URL scope are neither downloaded nor reported."""
    requests_get_mock = mocker.patch("agent.osv_agent.requests.get")
    run_command_mock = mocker.patch("agent.osv_agent._run_command")
    agent = osv_agent_with_scope_factory(r"https://example\.com.*")

    agent.process(message.Message.from_data("v3.asset.link", data={"url": url}))

    assert requests_get_mock.call_count == 0
    assert run_command_mock.call_count == 0
    assert len(agent_mock) == 0


def testAgentOSV_whenScopeUrlsRegexInvalid_doesNotDownloadLink(
    osv_agent_with_scope_factory: Callable[[str], osv_agent.OSVAgent],
    agent_mock: list[message.Message],
    mocker: plugin.MockerFixture,
) -> None:
    """An invalid scope regex skips links instead of crashing the agent."""
    requests_get_mock = mocker.patch("agent.osv_agent.requests.get")
    agent = osv_agent_with_scope_factory("https://(example.com")

    agent.process(
        message.Message.from_data(
            "v3.asset.link", data={"url": "https://example.com/package-lock.json"}
        )
    )

    assert requests_get_mock.call_count == 0


def testAgentOSV_whenFileWithScopeUrlsRegex_scansFile(
    osv_agent_with_scope_factory: Callable[[str], osv_agent.OSVAgent],
    scan_message_file: message.Message,
    agent_mock: list[message.Message],
    mocker: plugin.MockerFixture,
) -> None:
    """The URL scope does not apply to files, which have no URL."""
    run_command_mock = mocker.patch("agent.osv_agent._run_command", return_value=None)
    agent = osv_agent_with_scope_factory(r"https://example\.com.*")

    agent.process(scan_message_file)

    assert run_command_mock.called is True


def testAgentOSV_whenLinkWithCredentialsOutOfScope_doesNotLogCredentials(
    osv_agent_with_scope_factory: Callable[[str], osv_agent.OSVAgent],
    agent_mock: list[message.Message],
    mocker: plugin.MockerFixture,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Skipping an out-of-scope link logs it without the credentials of its `user:password@` part."""
    mocker.patch("agent.osv_agent.requests.get")
    agent = osv_agent_with_scope_factory(r"https://example\.com.*")
    caplog.set_level(logging.DEBUG, logger="agent.osv_agent")

    agent.process(
        message.Message.from_data(
            "v3.asset.link",
            data={"url": "https://admin:s3cr3t@out-of-scope.com/package-lock.json"},
        )
    )

    assert "https://out-of-scope.com/package-lock.json" in caplog.text
    assert "s3cr3t" not in caplog.text


def testAgentOSV_whenDomainServiceJavascriptLibrary_emitsVulnOnDomainAndPort(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    osv_api_output: dict[str, Any],
) -> None:
    """A JavaScript library found on a website is queried in npm and reported on its domain and port."""
    query_mock = mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api", return_value=osv_api_output
    )
    msg = message.Message.from_data(
        "v3.fingerprint.domain_name.service.library",
        data={
            "name": "www.example.com",
            "port": 443,
            "schema": "https",
            "library_name": "lodash",
            "library_version": "4.7.11",
            "library_type": "JAVASCRIPT_LIBRARY",
        },
    )

    test_agent.process(msg)

    assert query_mock.call_args.kwargs["ecosystem"] == "npm"
    assert len(agent_mock) > 0
    location = agent_mock[0].data["vulnerability_location"]
    assert location["domain_name"]["name"] == "www.example.com"
    assert location["metadata"] == [{"type": "PORT", "value": "443"}]


def testAgentOSV_whenWappalyzerJavascriptCategory_queriesNpm(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    osv_api_output: dict[str, Any],
) -> None:
    """Wappalyzer's `JavaScript libraries` category maps to the npm ecosystem."""
    query_mock = mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api", return_value=osv_api_output
    )
    msg = message.Message.from_data(
        "v3.fingerprint.domain_name.service.library",
        data={
            "name": "www.example.com",
            "library_name": "lodash",
            "library_version": "4.7.11",
            "library_type": "JavaScript libraries",
        },
    )

    test_agent.process(msg)

    assert query_mock.call_args.kwargs["ecosystem"] == "npm"
    assert len(agent_mock) > 0


def testAgentOSV_whenIpv4ServiceLibrary_emitsVulnOnIp(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    osv_api_output: dict[str, Any],
) -> None:
    """A library found on an IPv4 service is reported on that IP and port."""
    mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api", return_value=osv_api_output
    )
    msg = message.Message.from_data(
        "v3.fingerprint.ip.v4.service.library",
        data={
            "host": "1.2.3.4",
            "version": 4,
            "port": 8080,
            "library_name": "lodash",
            "library_version": "4.7.11",
            "library_type": "JAVASCRIPT_LIBRARY",
        },
    )

    test_agent.process(msg)

    assert len(agent_mock) > 0
    location = agent_mock[0].data["vulnerability_location"]
    assert location["ipv4"]["host"] == "1.2.3.4"
    assert location["metadata"] == [{"type": "PORT", "value": "8080"}]


def testAgentOSV_whenIpv6ServiceLibrary_emitsVulnOnIp(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    osv_api_output: dict[str, Any],
) -> None:
    """A library found on an IPv6 service is reported on that IP."""
    mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api", return_value=osv_api_output
    )
    msg = message.Message.from_data(
        "v3.fingerprint.ip.v6.service.library",
        data={
            "host": "2001:db8::1",
            "version": 6,
            "library_name": "lodash",
            "library_version": "4.7.11",
            "library_type": "JAVASCRIPT_LIBRARY",
        },
    )

    test_agent.process(msg)

    assert len(agent_mock) > 0
    assert agent_mock[0].data["vulnerability_location"]["ipv6"]["host"] == "2001:db8::1"


def testAgentOSV_whenServiceLibraryHasNoEcosystem_doesNotQueryOsv(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """Server software such as nginx is skipped: without an ecosystem it would match unrelated packages."""
    query_mock = mocker.patch("agent.api_manager.osv_service_api.query_osv_api")
    msg = message.Message.from_data(
        "v3.fingerprint.domain_name.service.library",
        data={
            "name": "www.example.com",
            "port": 443,
            "library_name": "nginx",
            "library_version": "1.18.0",
            "library_type": "BACKEND_COMPONENT",
        },
    )

    test_agent.process(msg)

    query_mock.assert_not_called()
    assert len(agent_mock) == 0


@pytest.mark.parametrize(
    "library_type", ["JavaScript libraries", "JavaScript frameworks", "UI frameworks"]
)
def testAgentOSV_whenWappalyzerWebLibraryCategory_queriesNpm(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    library_type: str,
) -> None:
    """Wappalyzer's web library categories are looked up in the npm ecosystem."""
    query_mock = mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api", return_value={}
    )
    msg = message.Message.from_data(
        "v3.fingerprint.domain_name.service.library",
        data={
            "name": "www.example.com",
            "library_name": "Bootstrap",
            "library_version": "3.3.7",
            "library_type": library_type,
        },
    )

    test_agent.process(msg)

    assert query_mock.call_args.kwargs["ecosystem"] == "npm"


@pytest.mark.parametrize(
    ("display_name", "npm_name"),
    [
        ("jQuery", "jquery"),
        ("jQuery UI", "jquery-ui"),
        ("Moment.js", "moment"),
        ("Vue.js", "vue"),
        ("RequireJS", "requirejs"),
        ("core-js", "core-js"),
        ("AngularJS", "angular"),
        ("Angular", "@angular/core"),
        ("Chart.js", "chart.js"),
        ("Foundation", "foundation-sites"),
    ],
)
def testAgentOSV_whenServiceLibraryDisplayName_queriesNpmPackageName(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    display_name: str,
    npm_name: str,
) -> None:
    """Web library display names are converted to their npm package names before the OSV query."""
    query_mock = mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api", return_value={}
    )
    msg = message.Message.from_data(
        "v3.fingerprint.domain_name.service.library",
        data={
            "name": "www.example.com",
            "library_name": display_name,
            "library_version": "1.0.0",
            "library_type": "JavaScript libraries",
        },
    )

    test_agent.process(msg)

    assert query_mock.call_args_list[0].kwargs["package_name"] == npm_name


def testAgentOSV_whenFileLibraryFingerprint_keepsLibraryName(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """File fingerprints already carry package names, so their name is not converted."""
    query_mock = mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api", return_value={}
    )
    msg = message.Message.from_data(
        "v3.fingerprint.file.library",
        data={
            "library_name": "Moment.js",
            "library_version": "2.18.1",
            "library_type": "JAVASCRIPT_LIBRARY",
        },
    )

    test_agent.process(msg)

    assert query_mock.call_args_list[0].kwargs["package_name"] == "Moment.js"


def testAgentOSV_whenServiceNpmLibraryHasNoVulnerabilities_queriesOsvOnce(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """An already lowercase npm package name is not queried a second time."""
    query_mock = mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api", return_value={}
    )
    msg = message.Message.from_data(
        "v3.fingerprint.domain_name.service.library",
        data={
            "name": "www.example.com",
            "library_name": "jQuery",
            "library_version": "3.7.1",
            "library_type": "JavaScript libraries",
        },
    )

    test_agent.process(msg)

    assert query_mock.call_count == 1
    assert len(agent_mock) == 0


def testAgentOSV_whenSameLibraryOnSeveralDomains_queriesOsvOnce(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """The OSV answer for a package version is reused across domains, each still gets its finding."""
    api_result = {
        "vulns": [
            {
                "aliases": ["CVE-2020-11022"],
                "database_specific": {"severity": "MODERATE"},
                "details": "jQuery test vulnerability.",
                "summary": "jQuery test vulnerability",
                "severity": [],
                "references": [],
            }
        ]
    }
    query_mock = mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api", return_value=api_result
    )
    cve_data = cve_service_api.CVE(
        risk="MEDIUM",
        description="jQuery test vulnerability.",
        fixed_version=None,
        cvss_v3_vector=None,
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)

    for domain in ["a.example.com", "b.example.com"]:
        test_agent.process(
            message.Message.from_data(
                "v3.fingerprint.domain_name.service.library",
                data={
                    "name": domain,
                    "library_name": "jQuery",
                    "library_version": "3.4.1",
                    "library_type": "JavaScript libraries",
                },
            )
        )

    assert query_mock.call_count == 1
    assert {
        vuln.data["vulnerability_location"]["domain_name"]["name"]
        for vuln in agent_mock
    } == {"a.example.com", "b.example.com"}
    assert {vuln.data["dna"] for vuln in agent_mock} == {
        "Use of Outdated Vulnerable Component: jquery@3.4.1: a.example.com",
        "Use of Outdated Vulnerable Component: jquery@3.4.1: b.example.com",
    }


@pytest.mark.parametrize(
    ("selector", "asset_data", "expected_location"),
    [
        (
            "v3.fingerprint.domain_name.service.library",
            {"name": "www.example.com", "port": 443},
            "www.example.com:443",
        ),
        (
            "v3.fingerprint.ip.v4.service.library",
            {"host": "1.2.3.4", "version": 4, "port": 8080},
            "1.2.3.4:8080",
        ),
        (
            "v3.fingerprint.ip.v6.service.library",
            {"host": "2001:db8::1", "version": 6, "port": 443},
            "[2001:db8::1]:443",
        ),
    ],
)
def testAgentOSV_whenServiceLibraryIsVulnerable_dnaAndDetailNameTheAsset(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    osv_api_output: dict[str, Any],
    selector: str,
    asset_data: dict[str, Any],
    expected_location: str,
) -> None:
    """A service library finding names its host and port, so the same library on another asset is a separate finding."""
    mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api", return_value=osv_api_output
    )
    msg = message.Message.from_data(
        selector,
        data={
            **asset_data,
            "library_name": "lodash",
            "library_version": "4.7.11",
            "library_type": "JAVASCRIPT_LIBRARY",
        },
    )

    test_agent.process(msg)

    assert len(agent_mock) > 0
    assert (
        agent_mock[0].data["dna"]
        == f"Use of Outdated Vulnerable Component: lodash@4.7.11: {expected_location}"
    )
    assert (
        f"- **Location**: {expected_location}" in agent_mock[0].data["technical_detail"]
    )


def testAgentOSV_whenOsvCacheIsFull_evictsLeastRecentlyUsedAnswer(
    test_agent: osv_agent.OSVAgent,
    mocker: plugin.MockerFixture,
) -> None:
    """The OSV answer cache keeps at most its maximum size, dropping the least recently used answer."""
    mocker.patch("agent.osv_agent.OSV_API_CACHE_MAX_SIZE", 2)
    query_mock = mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api", return_value={}
    )

    test_agent._query_osv_api("a", "1.0.0", "npm")
    test_agent._query_osv_api("b", "1.0.0", "npm")
    test_agent._query_osv_api("a", "1.0.0", "npm")
    test_agent._query_osv_api("c", "1.0.0", "npm")
    test_agent._query_osv_api("a", "1.0.0", "npm")
    test_agent._query_osv_api("b", "1.0.0", "npm")

    assert [call.kwargs["package_name"] for call in query_mock.call_args_list] == [
        "a",
        "b",
        "c",
        "b",
    ]


def testAgentOSV_whenOsvApiRaises_returnsNoneAndRetriesNextTime(
    test_agent: osv_agent.OSVAgent,
    mocker: plugin.MockerFixture,
) -> None:
    """A failed OSV request is not cached and does not raise out of the agent."""
    query_mock = mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api",
        side_effect=[requests.ConnectionError("down"), {}],
    )

    first = test_agent._query_osv_api("jquery", "3.4.1", "npm")
    second = test_agent._query_osv_api("jquery", "3.4.1", "npm")

    assert first is None
    assert second == {}
    assert query_mock.call_count == 2


def testAgentOSV_whenPeLibraryFingerprintMessage_emitsDistroRecordsWithUpstreamCve(
    mocker: plugin.MockerFixture,
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    pe_library_fingerprint_msg: message.Message,
    osvapi_putty_unscoped: dict[str, Any],
) -> None:
    """PE fingerprints keep the records of the native-library ecosystems and drop the others."""
    npm_record = {
        "id": "GHSA-npm-putty",
        "aliases": ["CVE-2026-0001"],
        "database_specific": {"severity": "HIGH"},
        "affected": [{"package": {"name": "putty", "ecosystem": "npm"}}],
    }
    query = mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api",
        return_value={"vulns": [*osvapi_putty_unscoped["vulns"], npm_record]},
    )
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )

    test_agent.process(pe_library_fingerprint_msg)

    assert query.call_args.kwargs.get("ecosystem") is None
    assert len(agent_mock) == 1
    assert "CVE-2024-31497" in agent_mock[0].data["title"]
    assert "CVE-2026-0001" not in agent_mock[0].data["title"]
    assert "CVE-2026-0001" not in agent_mock[0].data["description"]


def testAgentOSV_whenAlpinePackageFingerprintMessage_queriesEveryAlpineBranchWithTheFullVersion(
    mocker: plugin.MockerFixture,
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    alpine_package_fingerprint_msg: message.Message,
) -> None:
    """The unscoped `Alpine` ecosystem matches nothing in OSV, so each branch ecosystem is queried at the full version."""
    mocker.patch("agent.alpine_release.find_releases", return_value=[])
    query = mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api", return_value={}
    )

    test_agent.process(alpine_package_fingerprint_msg)

    ecosystems = [call.kwargs.get("ecosystem") for call in query.call_args_list]
    assert ecosystems == osv_agent.ALPINE_BRANCH_ECOSYSTEMS
    assert {call.kwargs.get("package_name") for call in query.call_args_list} == {
        "curl"
    }
    assert {call.kwargs.get("version") for call in query.call_args_list} == {
        "8.14.1-r1"
    }
    assert len(agent_mock) == 0


def testAgentOSV_whenAlpinePackageFingerprintMessage_emitsTheAdvisoryOnceAcrossBranches(
    mocker: plugin.MockerFixture,
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    alpine_package_fingerprint_msg: message.Message,
    osvapi_alpine_curl: dict[str, Any],
) -> None:
    """An advisory returned by several branches is reported once."""
    mocker.patch("agent.alpine_release.find_releases", return_value=[])
    mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api",
        side_effect=lambda package_name, version, ecosystem=None: (
            osvapi_alpine_curl if ecosystem != "Alpine" else {}
        ),
    )
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )

    test_agent.process(alpine_package_fingerprint_msg)

    assert len(agent_mock) == 1
    assert "CVE-2025-10148" in agent_mock[0].data["title"]


def testAgentOSV_whenAlpinePackageMatchesAnIndex_queriesOnlyThatRelease(
    mocker: plugin.MockerFixture,
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    alpine_package_fingerprint_msg: message.Message,
) -> None:
    """A package found in the index of a release is queried in that release only."""
    mocker.patch("agent.alpine_release.find_releases", return_value=["v3.20"])
    query = mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api", return_value={}
    )

    test_agent.process(alpine_package_fingerprint_msg)

    assert [call.kwargs.get("ecosystem") for call in query.call_args_list] == [
        "Alpine:v3.20"
    ]


def testAgentOSV_whenAlpineReleaseIsIdentified_recommendsTheFixOfThatRelease(
    mocker: plugin.MockerFixture,
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    alpine_package_fingerprint_msg: message.Message,
) -> None:
    """The recommended version is the one published in the package's release, not in a newer release."""
    mocker.patch("agent.alpine_release.find_releases", return_value=["v3.22"])
    advisory = {
        "id": "ALPINE-CVE-2025-10148",
        "upstream": ["CVE-2025-10148"],
        "details": "curl advisory",
        "affected": [
            {
                "package": {"name": "curl", "ecosystem": ecosystem},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": fixed}],
                    }
                ],
            }
            for ecosystem, fixed in (
                ("Alpine:v3.22", "8.14.1-r2"),
                ("Alpine:v3.23", "8.16.0-r0"),
            )
        ],
    }
    mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api",
        return_value={"vulns": [advisory]},
    )
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )

    test_agent.process(alpine_package_fingerprint_msg)

    assert len(agent_mock) == 1
    assert "8.14.1-r2" in agent_mock[0].data["recommendation"]
    assert "8.16.0-r0" not in agent_mock[0].data["recommendation"]


def testAgentOSV_whenACveIsListedByOneFittingReleaseOnly_reportsIt(
    mocker: plugin.MockerFixture,
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    alpine_package_fingerprint_msg: message.Message,
    alpine_curl_indexes: None,
    osvapi_alpine_curl: dict[str, Any],
) -> None:
    """Every fitting release is queried, and the CVE only a newer one lists is part of the finding."""
    advisory = {
        "id": "ALPINE-CVE-2025-13034",
        "upstream": ["CVE-2025-13034"],
        "details": "curl advisory",
        "affected": [
            {
                "package": {"name": "curl", "ecosystem": "Alpine:v3.21"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "8.14.1-r3"}],
                    }
                ],
            }
        ],
    }
    answers = {
        "Alpine:v3.20": osvapi_alpine_curl,
        "Alpine:v3.21": {"vulns": [advisory]},
    }
    query = mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api",
        side_effect=lambda package_name, version, ecosystem=None: answers[ecosystem],
    )
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )

    test_agent.process(alpine_package_fingerprint_msg)

    assert [call.kwargs.get("ecosystem") for call in query.call_args_list] == [
        "Alpine:v3.20",
        "Alpine:v3.21",
    ]
    assert len(agent_mock) == 1
    assert "CVE-2025-10148" in agent_mock[0].data["title"]
    assert "CVE-2025-13034" in agent_mock[0].data["title"]
    assert "8.14.1-r3" in agent_mock[0].data["recommendation"]


def testAgentOSV_whenSeveralReleasesFit_recommendsNoFixOfAnotherRelease(
    mocker: plugin.MockerFixture,
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    alpine_package_fingerprint_msg: message.Message,
    alpine_curl_indexes: None,
) -> None:
    """The fixed version of a release the package does not fit is not recommended."""
    advisory = {
        "id": "ALPINE-CVE-2025-10148",
        "upstream": ["CVE-2025-10148"],
        "details": "curl advisory",
        "affected": [
            {
                "package": {"name": "curl", "ecosystem": ecosystem},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": fixed}],
                    }
                ],
            }
            for ecosystem, fixed in (
                ("Alpine:v3.20", "8.14.1-r2"),
                ("Alpine:v3.21", "8.14.1-r3"),
                ("Alpine:v3.23", "8.17.0-r0"),
            )
        ],
    }
    mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api",
        return_value={"vulns": [advisory]},
    )
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )

    test_agent.process(alpine_package_fingerprint_msg)

    assert len(agent_mock) == 1
    assert "8.14.1-r3" in agent_mock[0].data["recommendation"]
    assert "8.17.0-r0" not in agent_mock[0].data["recommendation"]


@pytest.mark.parametrize("version", ["9.7_p1-r4", "2.42_rc1-r0", "20240705-r0"])
def testAgentOSV_whenAlpineVersionHasAnApkOnlyShape_queriesIt(
    version: str,
    mocker: plugin.MockerFixture,
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> None:
    """Suffixed and date versions are valid for an Alpine package and reach OSV unchanged."""
    mocker.patch("agent.alpine_release.find_releases", return_value=["v3.20"])
    query = mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api", return_value={}
    )
    fingerprint = message.Message.from_data(
        "v3.fingerprint.file.library",
        data={
            "library_name": "openssh",
            "library_version": version,
            "library_type": "ALPINE_PACKAGE",
        },
    )

    test_agent.process(fingerprint)

    assert [call.kwargs.get("version") for call in query.call_args_list] == [version]


def testAgentOSV_whenPythonLibraryFingerprintMessage_queriesPyPIWithTheNormalisedName(
    mocker: plugin.MockerFixture,
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> None:
    """A Python distribution is looked up once in the PyPI ecosystem under its PEP 503 name."""
    query = mocker.patch(
        "agent.api_manager.osv_service_api.query_osv_api", return_value={}
    )
    msg = message.Message.from_data(
        "v3.fingerprint.file.library",
        data={
            "library_name": "Flask_Cors",
            "library_version": "3.0.0",
            "library_type": "PYTHON_LIBRARY",
        },
    )

    test_agent.process(msg)

    assert [call.kwargs for call in query.call_args_list] == [
        {"package_name": "flask-cors", "version": "3.0.0", "ecosystem": "PyPI"}
    ]
    assert len(agent_mock) == 0


def _build_sbom_message(version: str) -> message.Message:
    """A CycloneDX SBOM file message holding one Django component."""
    content = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "components": [{"purl": f"pkg:pypi/django@{version}"}],
        }
    ).encode()
    return message.Message.from_data(
        "v3.asset.file", data={"content": content, "path": "bom.json"}
    )


def testAgentOSV_whenSbomHasEndOfLifeComponentAndNoCve_reportsEndOfLifeOnly(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    end_of_life_data: pathlib.Path,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An end-of-life component is reported when the CVE scan returns nothing."""
    monkeypatch.chdir(tmp_path)
    mocker.patch(
        "subprocess.run",
        return_value=subprocess.CompletedProcess([], 0, '{"results":[]}', None),
    )

    test_agent.process(_build_sbom_message("3.2.25"))

    assert len(agent_mock) == 1
    report = agent_mock[0].data
    assert report["title"] == "End-of-life software: Django 3.2"
    assert report["dna"] == "End-of-life software: Django 3.2"
    assert report["risk_rating"] == "HIGH"
    assert (
        report["short_description"] == "Django 3.2 no longer receives security updates."
    )
    assert report["description"] == "Django 3.2 reached end of life on 2024-04-01."
    assert (
        report["recommendation"] == "Upgrade Django to a supported release: 6.0, 5.2."
    )
    assert report["references"] == [
        {
            "title": "https://endoflife.date/django",
            "url": "https://endoflife.date/django",
        }
    ]
    assert report["security_issue"] is True
    assert report["privacy_issue"] is False
    assert report["has_public_exploit"] is False
    assert report["targeted_by_malware"] is False
    assert report["targeted_by_ransomware"] is False
    assert report["targeted_by_nation_state"] is False
    assert report["technical_detail"] == (
        "#### End-of-life software `Django 3.2`:\n"
        "- **Release**: `3.2`\n"
        "- **End of life**: `2024-04-01`\n"
        "- **Affected components**:\n"
        "  - `pkg:pypi/django@3.2.25`\n"
    )


def testAgentOSV_whenSbomHasCveAndEndOfLifeComponent_reportsBoth(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    end_of_life_data: pathlib.Path,
    fake_osv_output: str,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The CVE and the end-of-life findings of one SBOM are both reported."""
    monkeypatch.chdir(tmp_path)
    mocker.patch(
        "subprocess.run",
        return_value=subprocess.CompletedProcess([], 0, fake_osv_output, None),
    )
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH",
            description="description",
            fixed_version="2",
            cvss_v3_vector=None,
        ),
    )
    mocker.patch("agent.osv_output_handler.calculate_risk_rating", return_value="HIGH")

    test_agent.process(_build_sbom_message("3.2.25"))

    titles = [report.data["title"] for report in agent_mock]
    assert len(titles) == 2
    assert titles[0].startswith("Use of Outdated Vulnerable Component:") is True
    assert titles[1] == "End-of-life software: Django 3.2"


def testAgentOSV_whenSbomComponentIsSupported_reportsNothing(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    end_of_life_data: pathlib.Path,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A supported release is not reported."""
    monkeypatch.chdir(tmp_path)
    mocker.patch(
        "subprocess.run",
        return_value=subprocess.CompletedProcess([], 0, '{"results":[]}', None),
    )

    test_agent.process(_build_sbom_message("6.0.1"))

    assert len(agent_mock) == 0


def testAgentOSV_whenFileIsLockFile_doesNotReportEndOfLife(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    end_of_life_data: pathlib.Path,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A file scanned as a lock file gets no end-of-life report."""
    monkeypatch.chdir(tmp_path)
    mocker.patch(
        "subprocess.run",
        return_value=subprocess.CompletedProcess([], 0, '{"results":[]}', None),
    )
    content = (
        b'{"bomFormat": "CycloneDX", "components": [{"purl": "pkg:pypi/django@3.2"}]}'
    )

    test_agent.process(
        message.Message.from_data(
            "v3.asset.file",
            data={"content": content, "path": "package-lock.json"},
        )
    )

    assert len(agent_mock) == 0


def _run_scanner(
    command: list[str], lockfile_code: int, sbom_code: int, **kwargs: Any
) -> subprocess.CompletedProcess[str]:
    """Mock an OSV scanner that has no results and exits with a code per command."""
    code = lockfile_code if "--lockfile" in command else sbom_code
    return subprocess.CompletedProcess(
        command, code, '{"results":[]}', f"scanner error {code}\n"
    )


@pytest.mark.parametrize(
    "scanner_behaviour, expected_reasons",
    [
        (
            functools.partial(_run_scanner, lockfile_code=127, sbom_code=127),
            [
                "--lockfile: OSV scanner exited with code 127: scanner error 127;",
                "--sbom: OSV scanner",
            ],
        ),
        (
            functools.partial(_run_scanner, lockfile_code=129, sbom_code=130),
            ["exited with code 129", "exited with code 130"],
        ),
        (FileNotFoundError("osv-scanner is missing"), ["osv-scanner is missing"]),
        (subprocess.TimeoutExpired("osv-scanner", 600), ["timed out after 600"]),
    ],
)
def testProcess_whenSbomCannotBeChecked_recordsFailedSbomCheckOnScan(
    test_agent_with_reporting_engine: osv_agent.OSVAgent,
    scan_message_sbom_file: message.Message,
    scanner_behaviour: Callable[..., Any] | Exception,
    expected_reasons: list[str],
    caplog: pytest.LogCaptureFixture,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    requests_mock: rq_mock.mocker.Mocker,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
) -> None:
    """An SBOM that no command can check is recorded on the scan."""
    monkeypatch.chdir(tmp_path)
    mocker.patch("subprocess.run", side_effect=scanner_behaviour)
    requests_mock.post(
        "https://reporting.test/apis/robot",
        json={"data": {"addScanStatus": {"scanStatus": {"key": "sbom_check"}}}},
    )

    test_agent_with_reporting_engine.process(scan_message_sbom_file)

    assert requests_mock.call_count == 1
    assert requests_mock.last_request is not None
    assert requests_mock.last_request.headers["X-API-KEY"] == "api-key"
    body = requests_mock.last_request.json()
    assert "addScanStatus" in body["query"]
    assert body["variables"] == {"scanId": 42, "key": "sbom_check", "value": "failed"}
    assert len(agent_mock) == 1
    warnings = [
        record.getMessage()
        for record in caplog.records
        if record.levelname == "WARNING"
        and record.getMessage().startswith("Timeout occurred") is False
    ]
    assert len(warnings) == 1
    warning = warnings[0]
    assert warning.startswith("Could not check the file") is True
    assert all(reason in warning for reason in expected_reasons) is True


@pytest.mark.parametrize(
    "lockfile_code, sbom_code", [(0, 0), (128, 128), (127, 128), (127, 0), (128, 127)]
)
def testProcess_whenACommandChecksTheSbom_doesNotRecordAFailure(
    test_agent_with_reporting_engine: osv_agent.OSVAgent,
    scan_message_sbom_file: message.Message,
    lockfile_code: int,
    sbom_code: int,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    requests_mock: rq_mock.mocker.Mocker,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
) -> None:
    """One command checking the SBOM, with or without packages, is enough."""
    monkeypatch.chdir(tmp_path)
    mocker.patch(
        "subprocess.run",
        side_effect=functools.partial(
            _run_scanner, lockfile_code=lockfile_code, sbom_code=sbom_code
        ),
    )

    test_agent_with_reporting_engine.process(scan_message_sbom_file)

    assert requests_mock.call_count == 0


def testProcess_whenLockFileCannotBeChecked_doesNotRecordAFailure(
    test_agent_with_reporting_engine: osv_agent.OSVAgent,
    scan_message_file: message.Message,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    requests_mock: rq_mock.mocker.Mocker,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
) -> None:
    """Only SBOM files are recorded as failed."""
    monkeypatch.chdir(tmp_path)
    mocker.patch(
        "subprocess.run",
        side_effect=functools.partial(_run_scanner, lockfile_code=127, sbom_code=127),
    )

    test_agent_with_reporting_engine.process(scan_message_file)

    assert requests_mock.call_count == 0
    assert len(agent_mock) == 0


def testProcess_whenReportingEngineArgumentsAreMissing_onlyLogs(
    test_agent: osv_agent.OSVAgent,
    scan_message_sbom_file: message.Message,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    requests_mock: rq_mock.mocker.Mocker,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An agent without the reporting engine arguments only logs the failure."""
    monkeypatch.chdir(tmp_path)
    mocker.patch(
        "subprocess.run",
        side_effect=functools.partial(_run_scanner, lockfile_code=127, sbom_code=127),
    )

    test_agent.process(scan_message_sbom_file)

    assert requests_mock.call_count == 0
    assert "reporting engine arguments are missing" in caplog.text
    assert len(agent_mock) == 1


def testProcess_whenScannerRunsTooLong_stopsEachCommandAfterTheTimeout(
    test_agent: osv_agent.OSVAgent,
    scan_message_file: message.Message,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
) -> None:
    """Both commands are bounded and a lock file that times out ends without findings."""
    monkeypatch.chdir(tmp_path)
    run_mock = mocker.patch(
        "subprocess.run", side_effect=subprocess.TimeoutExpired("osv-scanner", 600)
    )

    test_agent.process(scan_message_file)

    assert [call.kwargs["timeout"] for call in run_mock.call_args_list] == [600, 600]
    assert len(agent_mock) == 0


def testProcess_whenScannerTimesOutOnARepositoryFile_scansTheOtherFiles(
    test_agent: osv_agent.OSVAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    repository_asset_message: message.Message,
    fake_osv_output: str,
    mocker: plugin.MockerFixture,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
) -> None:
    """A timeout on one file of a repository does not end the scan of the repository."""
    monkeypatch.chdir(tmp_path)
    asset_path = tmp_path / utils.construct_repository_asset_directory_name(
        "https://github.com/org/repo.git",
        "a1a10cdbc6551ba359169a3033f193b7f8c1b95d",
    )
    asset_path.mkdir()
    for file_name in ("package-lock.json", "yarn.lock"):
        (asset_path / file_name).write_text("{}", encoding="utf-8")
    mocker.patch("agent.osv_agent.ASSETS_CODE_PATH", str(tmp_path))
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH",
            description="Test vulnerability",
            fixed_version="",
            cvss_v3_vector=None,
        ),
    )
    run_mock = mocker.patch(
        "subprocess.run",
        side_effect=functools.partial(
            _run_slow_scanner, slow_file_name="yarn.lock", output=fake_osv_output
        ),
    )

    test_agent.process(repository_asset_message)

    assert {call.args[0][-1] for call in run_mock.call_args_list} == {
        "package-lock.json",
        "yarn.lock",
    }
    assert len(agent_mock) > 0


def _run_slow_scanner(
    command: list[str], slow_file_name: str, output: str, **kwargs: Any
) -> subprocess.CompletedProcess[str]:
    """Mock an OSV scanner that times out on one file and finds vulnerabilities in the others."""
    if command[-1] == slow_file_name:
        raise subprocess.TimeoutExpired(command, 600)
    return subprocess.CompletedProcess(command, 1, output, None)
