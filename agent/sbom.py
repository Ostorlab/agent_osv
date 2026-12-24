"""Recognise SBOM documents from their content and read the package URLs of their components."""

import codecs
import json
import re
from collections.abc import Iterator
from typing import Any
from xml.etree import ElementTree

from agent import package_url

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
SPDX_YAML_PACKAGE_URL_PATTERN = re.compile(
    r"""referenceLocator["']?[ \t]*:[ \t]*(?:"(pkg:[^"\n]*)"|'(pkg:[^'\n]*)'|(pkg:[^\s,}\]]+))"""
)
SPDX_TAG_VALUE_PACKAGE_URL_PATTERN = re.compile(
    r"^ExternalRef:[ \t]*PACKAGE[-_]MANAGER[ \t]+purl[ \t]+(pkg:\S+)", re.MULTILINE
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


def extract_package_urls(content: bytes) -> list[str]:
    """Return the package URLs of the components of an SBOM.

    A CycloneDX or SPDX JSON component whose package URL has no version gets the version of the component.
    Entries of an unexpected type are skipped.

    Args:
        content: The file content.

    Returns:
        The package URLs in document order without duplicates, empty when the content is not a readable SBOM.
    """
    file_name = detect_file_name(content)
    document = strip_byte_order_mark(content).lstrip()
    found: Iterator[str]
    if file_name == CYCLONEDX_JSON_FILE_NAME:
        found = _read_cyclonedx_json(json.loads(document))
    elif file_name == CYCLONEDX_XML_FILE_NAME:
        found = _read_cyclonedx_xml(document)
    elif file_name == SPDX_JSON_FILE_NAME:
        found = _read_spdx_json(json.loads(document))
    elif file_name == SPDX_YAML_FILE_NAME:
        found = _read_spdx_yaml(document)
    elif file_name == SPDX_TAG_VALUE_FILE_NAME:
        found = _read_spdx_tag_value(document)
    else:
        return []
    return list(dict.fromkeys(url.encode(errors="replace").decode() for url in found))


def _keep_dictionaries(value: Any) -> list[dict[str, Any]]:
    """Return the objects of a JSON value expected to be a list of objects."""
    if isinstance(value, list) is False:
        return []
    return [item for item in value if isinstance(item, dict) is True]


def _build_versioned_url(url: Any, version: Any) -> str | None:
    """Return the package URL completed with the version, None when it is not a package URL."""
    if isinstance(url, str) is False or url.startswith("pkg:") is False:
        return None
    if isinstance(version, str) is False:
        return str(url)
    return package_url.add_version(url, version)


def _read_cyclonedx_json(document: dict[str, Any]) -> Iterator[str]:
    """Yield the package URLs of the components and nested components of a CycloneDX JSON document."""
    pending = _keep_dictionaries(document.get("components"))[::-1]
    while len(pending) > 0:
        component = pending.pop()
        url = _build_versioned_url(component.get("purl"), component.get("version"))
        if url is not None:
            yield url
        pending.extend(_keep_dictionaries(component.get("components"))[::-1])


def _get_local_name(element: ElementTree.Element) -> str:
    """Return the tag of an XML element without its namespace."""
    return element.tag.rpartition("}")[2]


def _find_xml_components(element: ElementTree.Element) -> list[ElementTree.Element]:
    """Return the components listed directly under an XML element."""
    return [
        component
        for container in element
        if _get_local_name(container) == "components"
        for component in container
        if _get_local_name(component) == "component"
    ]


def _read_cyclonedx_xml(document: bytes) -> Iterator[str]:
    """Yield the package URLs of the components and nested components of a CycloneDX XML document."""
    try:
        root = ElementTree.fromstring(document)
    except (ElementTree.ParseError, LookupError, ValueError):
        return
    pending = _find_xml_components(root)[::-1]
    while len(pending) > 0:
        component = pending.pop()
        values = {
            _get_local_name(child): (child.text or "").strip() for child in component
        }
        url = _build_versioned_url(values.get("purl"), values.get("version"))
        if url is not None:
            yield url
        pending.extend(_find_xml_components(component)[::-1])


def _read_spdx_json(document: dict[str, Any]) -> Iterator[str]:
    """Yield the package URLs of the external references of an SPDX JSON document."""
    for package in _keep_dictionaries(document.get("packages")):
        for reference in _keep_dictionaries(package.get("externalRefs")):
            if reference.get("referenceType") != "purl":
                continue
            url = _build_versioned_url(
                reference.get("referenceLocator"), package.get("versionInfo")
            )
            if url is not None:
                yield url


def _read_spdx_yaml(document: bytes) -> Iterator[str]:
    """Yield the package URLs of the reference locators of an SPDX YAML document."""
    for line in document.decode(errors="ignore").splitlines():
        for match in SPDX_YAML_PACKAGE_URL_PATTERN.finditer(line):
            yield next(group for group in match.groups() if group is not None)


def _read_spdx_tag_value(document: bytes) -> Iterator[str]:
    """Yield the package URLs of the external references of an SPDX tag-value document."""
    text = document.decode(errors="ignore")
    for match in SPDX_TAG_VALUE_PACKAGE_URL_PATTERN.finditer(text):
        yield match.group(1)
