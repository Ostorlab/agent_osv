"""Unittests for the SBOM format detection."""

import pytest

from agent import sbom


@pytest.mark.parametrize(
    "content, file_name",
    [
        (b'{"bomFormat": "CycloneDX", "specVersion": "1.5"}', "bom.json"),
        (b'\xef\xbb\xbf\n{"bomFormat": "CycloneDX"}', "bom.json"),
        (
            b'<?xml version="1.0"?>\n<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1"></bom>',
            "bom.xml",
        ),
        (
            b'<c:bom version="1" xmlns:c="http://cyclonedx.org/schema/bom/1.4"></c:bom>',
            "bom.xml",
        ),
        (
            b'<?xml version="1.0"?>\n<!-- one --><!-- <two> -->\n<bom xmlns="http://cyclonedx.org/schema/bom/1.6">',
            "bom.xml",
        ),
        (b'{"spdxVersion": "SPDX-2.3", "packages": []}', "sbom.spdx.json"),
        (b"SPDXID: SPDXRef-DOCUMENT\nspdxVersion: SPDX-2.3\n", "sbom.spdx.yml"),
        (b"SPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0\n", "sbom.spdx"),
    ],
)
def testDetectFileName_whenContentIsSbom_returnsNameOfItsFormat(
    content: bytes, file_name: str
) -> None:
    """Each SBOM format gets a file name OSV scanner accepts for it."""
    assert sbom.detect_file_name(content) == file_name


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"django==3.2.1\n",
        b'{"name": "app", "lockfileVersion": 3, "packages": {}}',
        b'{"bomFormat": "CycloneDX"',
        b'{"spdxVersion": null}',
        b'<project xmlns="http://maven.apache.org/POM/4.0.0"></project>',
        b'<root><bom xmlns="http://cyclonedx.org/schema/bom/1.5"></bom></root>',
        b'<!-- <bom xmlns="http://cyclonedx.org/schema/bom/1.5"> --><project></project>',
        b"\xdd\xff\x00",
        pytest.param(b'{"bomFormat":' * 1_000_000, id="deeply nested JSON"),
        pytest.param(b"<bom " * 200_000, id="unclosed bom tags"),
        pytest.param(b"<!-- -->" * 200_000, id="only XML comments"),
    ],
)
def testDetectFileName_whenContentIsNotSbom_returnsNone(content: bytes) -> None:
    """Lock files, unrelated documents and invalid content are not SBOMs."""
    assert sbom.detect_file_name(content) is None
