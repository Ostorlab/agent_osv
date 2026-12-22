"""Unittests for CVE service api."""

import logging
import re

import pytest
import requests
import requests_mock as rq_mock
from pytest_mock import plugin

from agent import cve_service_api


def testGetCveData_withResponse_returnRiskRating() -> None:
    """Get the information of a real CVE."""
    cve_data = cve_service_api.get_cve_data_from_api("CVE-2021-31402")

    assert cve_data.risk == "HIGH"
    assert (
        cve_data.description
        == "The dio package 4.0.0 for Dart allows CRLF injection if the attacker controls the HTTP method string, "
        "a different vulnerability than CVE-2020-35669."
    )
    assert cve_data.fixed_version == "5.0.0"
    assert cve_data.cvss_v3_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"


def testGetCveData_whenException_returnDefaultValue(
    mocker: plugin.MockerFixture,
    requests_mock: rq_mock.mocker.Mocker,
) -> None:
    requests_mock.get(
        re.compile("https://services.nvd.nist.gov/.*"),
        text="<html><body><h1>503 Service Unavailable</h1>"
        "\nNo server is available to handle this request.\n</body></html>\n",
    )
    mocker.patch("time.sleep")

    cve_data = cve_service_api.get_cve_data_from_api("CVE-2021-1234")

    assert cve_data.risk == "POTENTIALLY"


def testGetCveData_whenRateLimitException_waitFixedBeforeRetry(
    mocker: plugin.MockerFixture,
    requests_mock: rq_mock.mocker.Mocker,
) -> None:
    requests_mock.get(
        re.compile("https://services.nvd.nist.gov/.*"),
        text="<html><body><h1>503 Service Unavailable</h1>"
        "\nNo server is available to handle this request.\n</body></html>\n",
    )
    time_mocked = mocker.patch("time.sleep")

    cve_service_api.get_cve_data_from_api("CVE-2021-1234")

    assert requests_mock.call_count == 10
    assert time_mocked.call_count == 9
    assert time_mocked.call_args_list[0][0][0] == 30.0


def testGetCveData_whenReadTimeoutThenResponse_shouldRetryAndReturnCveData(
    mocker: plugin.MockerFixture,
    requests_mock: rq_mock.mocker.Mocker,
    nvd_output: str,
) -> None:
    """A read timeout is not a requests.ConnectionError, it must be retried as well."""
    requests_mock.get(
        re.compile("https://services.nvd.nist.gov/.*"),
        [{"exc": requests.ReadTimeout}, {"text": nvd_output}],
    )
    mocker.patch("time.sleep")

    cve_data = cve_service_api.get_cve_data_from_api("CVE-2021-37713")

    assert requests_mock.call_count == 2
    assert cve_data.risk == "HIGH"


def testGetCveData_whenReadTimeoutPersists_shouldLogAndReturnDefaultValue(
    mocker: plugin.MockerFixture,
    requests_mock: rq_mock.mocker.Mocker,
    caplog: pytest.LogCaptureFixture,
) -> None:
    requests_mock.get(
        re.compile("https://services.nvd.nist.gov/.*"), exc=requests.ReadTimeout
    )
    mocker.patch("time.sleep")

    with caplog.at_level(logging.WARNING):
        cve_data = cve_service_api.get_cve_data_from_api("CVE-2021-37713")

    assert requests_mock.call_count == 10
    assert cve_data.risk == "POTENTIALLY"
    assert "NVD lookup of CVE-2021-37713 failed after 10 attempts" in caplog.text


def testGetCveData_whenJsonDataIsMissingItems_ReturnDefault(
    requests_mock: rq_mock.mocker.Mocker,
    nvd_output: str,
) -> None:
    requests_mock.get(
        re.compile("https://services.nvd.nist.gov/.*"),
        text=nvd_output,
    )

    cve = cve_service_api.get_cve_data_from_api("CVE-2021-37713")

    assert requests_mock.call_count == 1
    assert cve.risk == "HIGH"
    assert cve.cvss_v3_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"


def testGetCveData_whenSameCveAskedTwice_callsTheApiOnce(
    requests_mock: rq_mock.mocker.Mocker,
    nvd_output: str,
) -> None:
    """Advisories repeating one CVE cost a single NVD call."""
    requests_mock.get(
        re.compile("https://services.nvd.nist.gov/.*"),
        text=nvd_output,
    )

    first = cve_service_api.get_cve_data_from_api("CVE-2021-42386")
    second = cve_service_api.get_cve_data_from_api("CVE-2021-42386")

    assert requests_mock.call_count == 1
    assert first == second
    assert second.risk == "HIGH"


def testGetCveData_whenLookupFellBackToDefault_asksAgainNextTime(
    mocker: plugin.MockerFixture,
    requests_mock: rq_mock.mocker.Mocker,
    nvd_output: str,
) -> None:
    """A found CVE is answered from memory while a failed lookup is retried."""
    requests_mock.get(
        re.compile(".*cveId=CVE-2021-42386"),
        text=nvd_output,
    )
    requests_mock.get(
        re.compile(".*cveId=CVE-2021-37713"),
        exc=requests.ReadTimeout,
    )
    mocker.patch("time.sleep")

    cve_service_api.get_cve_data_from_api("CVE-2021-42386")
    cve_service_api.get_cve_data_from_api("CVE-2021-42386")
    cve_service_api.get_cve_data_from_api("CVE-2021-37713")
    cve_service_api.get_cve_data_from_api("CVE-2021-37713")

    assert requests_mock.call_count == 21


def testGetCveData_whenCacheIsFull_keepsNoNewEntry(
    mocker: plugin.MockerFixture,
    requests_mock: rq_mock.mocker.Mocker,
    nvd_output: str,
) -> None:
    """Past the size cap, a new CVE is asked from the API on every occurrence."""
    requests_mock.get(
        re.compile("https://services.nvd.nist.gov/.*"),
        text=nvd_output,
    )
    mocker.patch.object(cve_service_api, "CVE_CACHE_MAX_SIZE", 1)

    cve_service_api.get_cve_data_from_api("CVE-2021-42386")
    cve_service_api.get_cve_data_from_api("CVE-2021-42386")
    cve_service_api.get_cve_data_from_api("CVE-2021-37713")
    cve_service_api.get_cve_data_from_api("CVE-2021-37713")

    assert requests_mock.call_count == 3
