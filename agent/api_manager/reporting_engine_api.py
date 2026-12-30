"""Record statuses of a scan on the reporting engine."""

import logging
from typing import Any

import requests
import tenacity
from tenacity import stop, wait

logger = logging.getLogger(__name__)

NUMBER_RETRIES = 3
WAIT_BETWEEN_RETRIES = 2
REQUEST_TIMEOUT = 30

ADD_SCAN_STATUS_MUTATION = """
    mutation newScanStatus($scanId: Int!, $key: String!, $value: String!) {
        addScanStatus(scanId: $scanId, key: $key, value: $value) {
            scanStatus {
                key
            }
        }
    }
"""


class ServerError(requests.HTTPError):
    """The reporting engine answered with a 5xx status."""


@tenacity.retry(
    stop=stop.stop_after_attempt(NUMBER_RETRIES),
    wait=wait.wait_fixed(WAIT_BETWEEN_RETRIES),
    retry=tenacity.retry_if_exception_type(
        (requests.ConnectionError, requests.Timeout, ServerError)
    ),
    reraise=True,
)
def _post(url: str, api_key: str, variables: dict[str, Any]) -> requests.Response:
    """Send the scan status mutation.

    Raises:
        requests.RequestException: The request failed or was answered with an error status.
    """
    response = requests.post(
        url,
        json={"query": ADD_SCAN_STATUS_MUTATION, "variables": variables},
        headers={"X-API-KEY": api_key},
        timeout=REQUEST_TIMEOUT,
    )
    if response.status_code >= 500:
        raise ServerError(f"Server error {response.status_code}", response=response)
    response.raise_for_status()
    return response


def report_failed_sbom_check(url: str, api_key: str, scan_id: int) -> None:
    """Record on the scan that an SBOM could not be checked, a failure of the call is logged.

    Args:
        url: The URL of the robot GraphQL API of the reporting engine.
        api_key: The API key of the reporting engine.
        scan_id: The id of the scan on the reporting engine.
    """
    variables = {"scanId": scan_id, "key": "sbom_check", "value": "failed"}
    try:
        response_data = _post(url, api_key, variables).json()
    except (requests.RequestException, ValueError) as e:
        logger.error("Could not report the failed SBOM check of %s: %s", scan_id, e)
        return
    if isinstance(response_data, dict) is False:
        logger.error(
            "Unexpected answer to the failed SBOM check of %s: %s",
            scan_id,
            response_data,
        )
        return
    errors = response_data.get("errors")
    if errors is not None and errors != []:
        logger.error(
            "Reporting engine rejected the failed SBOM check of %s: %s",
            scan_id,
            errors,
        )
        return
    data = response_data.get("data")
    result: Any = None
    if isinstance(data, dict) is True:
        result = data.get("addScanStatus")
    scan_status: Any = None
    if isinstance(result, dict) is True:
        scan_status = result.get("scanStatus")
    if scan_status is None:
        logger.error(
            "Reporting engine did not record the failed SBOM check of %s: %s",
            scan_id,
            response_data,
        )
