"""Tests of the statuses the agent records on the reporting engine."""

import logging
import pathlib
import subprocess
from typing import Any

import pytest
import requests
import requests_mock as rq_mock
from ostorlab.agent.message import message
from pytest_mock import plugin

from agent import osv_agent


def _run_failing_scanner(
    command: list[str], **kwargs: Any
) -> subprocess.CompletedProcess[str]:
    """Mock an OSV scanner that exits with a general error."""
    return subprocess.CompletedProcess(command, 127, '{"results":[]}', "scanner error")


def _count_logged_errors(caplog: pytest.LogCaptureFixture) -> int:
    """Count the errors logged by the reporting engine calls."""
    return len(
        [
            record
            for record in caplog.records
            if record.name == "agent.api_manager.reporting_engine_api"
            and record.levelno == logging.ERROR
        ]
    )


@pytest.mark.parametrize(
    "response, expected_calls",
    [
        ({"exc": requests.ConnectionError}, 3),
        ({"exc": requests.ConnectTimeout}, 3),
        ({"exc": requests.ReadTimeout}, 3),
        ({"status_code": 500}, 3),
        ({"status_code": 503}, 3),
        ({"status_code": 400}, 1),
        ({"status_code": 403}, 1),
        ({"text": "not json"}, 1),
        ({"text": "null"}, 1),
        ({"json": ["errors"]}, 1),
        ({"json": {"errors": [{"message": "denied"}]}}, 1),
        ({"json": {}}, 1),
        ({"json": {"data": None}}, 1),
        ({"json": {"data": {}}}, 1),
        ({"json": {"data": "unexpected"}}, 1),
        ({"json": {"data": {"addScanStatus": "unexpected"}}}, 1),
        ({"json": {"data": {"addScanStatus": None}}}, 1),
        ({"json": {"data": {"addScanStatus": {"scanStatus": None}}}}, 1),
    ],
)
def testProcess_whenRecordingTheFailureFails_retriesTransientFailuresAndLogsOnce(
    test_agent_with_reporting_engine: osv_agent.OSVAgent,
    scan_message_sbom_file: message.Message,
    response: dict[str, Any],
    expected_calls: int,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    requests_mock: rq_mock.mocker.Mocker,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
) -> None:
    """A failed call to the reporting engine does not stop the processing."""
    monkeypatch.chdir(tmp_path)
    mocker.patch("subprocess.run", side_effect=_run_failing_scanner)
    mocker.patch("time.sleep")
    requests_mock.post("https://reporting.test/apis/robot", **response)

    test_agent_with_reporting_engine.process(scan_message_sbom_file)

    assert requests_mock.call_count == expected_calls
    assert _count_logged_errors(caplog) == 1
    assert "failed SBOM check of 42" in caplog.text
    assert len(agent_mock) == 1


@pytest.mark.parametrize(
    "extra_answer",
    [{}, {"errors": None}, {"errors": []}],
)
def testProcess_whenReportingEngineRecordsTheStatus_logsNoError(
    test_agent_with_reporting_engine: osv_agent.OSVAgent,
    scan_message_sbom_file: message.Message,
    extra_answer: dict[str, Any],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    requests_mock: rq_mock.mocker.Mocker,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
) -> None:
    """A recorded status with a null or empty list of errors is a success."""
    monkeypatch.chdir(tmp_path)
    mocker.patch("subprocess.run", side_effect=_run_failing_scanner)
    requests_mock.post(
        "https://reporting.test/apis/robot",
        json={"data": {"addScanStatus": {"scanStatus": {"key": "sbom_check"}}}}
        | extra_answer,
    )

    test_agent_with_reporting_engine.process(scan_message_sbom_file)

    assert requests_mock.call_count == 1
    assert _count_logged_errors(caplog) == 0
