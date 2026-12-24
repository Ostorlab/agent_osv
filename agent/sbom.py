"""Recognise SBOM documents from their content."""

import codecs
import json
import re

CYCLONEDX_JSON_FILE_NAME = "bom.json"
CYCLONEDX_XML_FILE_NAME = "bom.xml"
SPDX_JSON_FILE_NAME = "sbom.spdx.json"
SPDX_YAML_FILE_NAME = "sbom.spdx.yml"
SPDX_TAG_VALUE_FILE_NAME = "sbom.spdx"

CYCLONEDX_XML_ROOT_PATTERN = re.compile(
    rb"(?:\s++|<\?.*?\?>|<!--.*?-->|<!DOCTYPE[^>]*+>)*+"
    rb"<(?:[\w.-]+:)?bom\s[^>]*[\"']http://cyclonedx\.org/schema/bom/",
    re.DOTALL,
)
SBOM_JSON_KEYS = (b'"bomFormat"', b'"spdxVersion"')
SPDX_TAG_VALUE_PATTERN = re.compile(rb"^SPDXVersion:\s*SPDX-", re.MULTILINE)
SPDX_YAML_PATTERN = re.compile(
    rb"^[\"']?spdxVersion[\"']?:\s*[\"']?SPDX-", re.MULTILINE
)


def strip_byte_order_mark(content: bytes) -> bytes:
    """Return the content without its UTF-8 byte order mark, which OSV scanner fails to parse."""
    return content.removeprefix(codecs.BOM_UTF8)


def detect_file_name(content: bytes) -> str | None:
    """Return a file name OSV scanner accepts for the SBOM format of the content.

    OSV scanner picks the SBOM format from the file name and rejects the names the CycloneDX and SPDX
    specifications do not define.

    Args:
        content: The content of the file.

    Returns:
        The file name of the detected format, None when the content is not a CycloneDX or SPDX document.
    """
    document = strip_byte_order_mark(content).lstrip()
    if document.startswith(b"{") is True:
        return _detect_json_file_name(document)
    if document.startswith(b"<") is True:
        if CYCLONEDX_XML_ROOT_PATTERN.match(document) is not None:
            return CYCLONEDX_XML_FILE_NAME
        return None
    if SPDX_TAG_VALUE_PATTERN.search(document) is not None:
        return SPDX_TAG_VALUE_FILE_NAME
    if SPDX_YAML_PATTERN.search(document) is not None:
        return SPDX_YAML_FILE_NAME
    return None


def _detect_json_file_name(document: bytes) -> str | None:
    """Return the file name of a JSON SBOM, None when the JSON is invalid, nested too deeply or not an SBOM.

    The document is parsed only when it holds a key that identifies an SBOM, since lock files can be very large.
    """
    if any(key in document for key in SBOM_JSON_KEYS) is False:
        return None
    try:
        parsed = json.loads(document)
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
        return None
    if parsed.get("bomFormat") == "CycloneDX":
        return CYCLONEDX_JSON_FILE_NAME
    if str(parsed.get("spdxVersion", "")).startswith("SPDX-") is True:
        return SPDX_JSON_FILE_NAME
    return None
