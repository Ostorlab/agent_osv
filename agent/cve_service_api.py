"""module responsible for retrieving the risk rating of a vulnerability"""

import dataclasses
import json
import logging

import requests
import tenacity
from tenacity import stop, wait

CVE_MITRE_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
REQUEST_TIMEOUT = 60
CVE_CACHE_MAX_SIZE = 50_000

logger = logging.getLogger(__name__)


@dataclasses.dataclass
class CVE:
    risk: str
    description: str
    fixed_version: str | None
    cvss_v3_vector: str | None


default_cve = CVE(
    risk="POTENTIALLY", description="", fixed_version="", cvss_v3_vector=""
)

_cve_cache: dict[str, CVE] = {}


def get_cve_data_from_api(cve_id: str, api_key: str | None = None) -> CVE:
    """Return the details of a CVE, asking the NVD API once per CVE for the life of the agent.

    Distribution advisories repeat the same upstream CVE many times, so a found CVE is kept and answered from memory.
    A lookup that fell back to the default CVE is not kept and is asked again next time.

    Args:
        cve_id: the cve id to obtain its details
        api_key: the NVD API key

    Returns:
        CVE object.
    """
    cached = _cve_cache.get(cve_id)
    if cached is not None:
        return cached
    cve = _fetch_cve_data(cve_id, api_key)
    if cve is not default_cve and len(_cve_cache) < CVE_CACHE_MAX_SIZE:
        _cve_cache[cve_id] = cve
    return cve


def _log_and_return_default_cve(retry_state: tenacity.RetryCallState) -> CVE:
    """Fall back to the default CVE so an NVD failure never stops the scan."""
    cve_id = (
        retry_state.args[0]
        if len(retry_state.args) > 0
        else retry_state.kwargs.get("cve_id")
    )
    error = retry_state.outcome.exception() if retry_state.outcome is not None else None
    logger.warning(
        "NVD lookup of %s failed after %d attempts, using the default risk rating: %s",
        cve_id,
        retry_state.attempt_number,
        error,
    )
    return default_cve


@tenacity.retry(
    stop=stop.stop_after_attempt(10),
    # wait for 30 seconds before retrying
    wait=wait.wait_fixed(30),
    retry=tenacity.retry_if_exception_type(
        (
            requests.ConnectionError,
            requests.Timeout,
            requests.HTTPError,
            json.JSONDecodeError,
        )
    ),
    retry_error_callback=_log_and_return_default_cve,
)
def _fetch_cve_data(cve_id: str, api_key: str | None = None) -> CVE:
    """Given a CVE ID, retrieve the risk rating from the MITRE CVE API.
    Args:
        cve_id: the cve id to obtain its details
    Returns:
        CVE object.
    """
    url = f"{CVE_MITRE_BASE_URL}{cve_id}"
    headers = {
        "Content-Type": "application/json",
    }
    if api_key is not None:
        headers["apiKey"] = api_key
    response = requests.get(url, headers=headers, timeout=REQUEST_TIMEOUT)
    data = json.loads(response.text)
    cve_items = data.get("vulnerabilities", {})
    if len(cve_items) > 0:
        first_cve_item = cve_items[0]
        try:
            fixed_version = (
                first_cve_item.get("cve", {})
                .get("configurations", [{}])[0]
                .get("nodes", [{}])[0]
                .get("cpeMatch", [{}])[-1]
                .get("versionEndExcluding", "")
            )
        except IndexError:
            fixed_version = ""
        try:
            descriptions = first_cve_item.get("cve", {}).get("descriptions")
            description = next(
                item["value"] for item in descriptions if item["lang"] == "en"
            )
        except IndexError:
            description = ""

        risk = (
            first_cve_item.get("cve", {})
            .get("metrics", {})
            .get("cvssMetricV31", [{}])[0]
            .get("cvssData", {})
            .get("baseSeverity", "")
        )
        cvss_v3_vector = (
            first_cve_item.get("cve", {})
            .get("metrics", {})
            .get("cvssMetricV31", [{}])[0]
            .get("cvssData", {})
            .get("vectorString", "")
        )
        return CVE(
            risk=risk,
            description=description,
            fixed_version=fixed_version,
            cvss_v3_vector=cvss_v3_vector,
        )
    return default_cve
