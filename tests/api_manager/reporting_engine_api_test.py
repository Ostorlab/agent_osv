"""Tests of the statuses the agent records on the reporting engine."""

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
    return subprocess.CompletedProcess(command, 127, '{"results":[]}', None)


@pytest.mark.parametrize(
    "response",
    [
        {"exc": requests.ConnectionError},
        {"status_code": 500},
        {"text": "not json"},
        {"json": {"errors": [{"message": "denied"}]}},
    ],
)
def testProcess_whenRecordingTheFailureFails_logsAndStillReportsEndOfLife(
    test_agent_with_reporting_engine: osv_agent.OSVAgent,
    scan_message_sbom_file: message.Message,
    response: dict[str, Any],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    requests_mock: rq_mock.mocker.Mocker,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A failed call to the reporting engine does not stop the processing."""
    mocker.patch(
        "subprocess.run",
        side_effect=_run_failing_scanner,
    )
    mocker.patch("time.sleep")
    requests_mock.post("https://reporting.test/apis/robot", **response)

    test_agent_with_reporting_engine.process(scan_message_sbom_file)

    assert "failed SBOM check of 42" in caplog.text
    assert len(agent_mock) == 1
