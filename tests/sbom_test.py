"""Unittests for the SBOM format detection."""

import json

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


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(
            b'\xef\xbb\xbf{"bomFormat": "CycloneDX", "metadata": {"component": {"purl": "pkg:npm/app@1"}},'
            b' "components": [{"purl": "pkg:pypi/django@3.2.25", "pedigree": {"ancestors": [{"purl": "pkg:npm/old@1"}]},'
            b' "components": [{"purl": "pkg:npm/%40angular/core", "version": "12.2.17"}]},'
            b' {"purl": "pkg:pypi/django@3.2.25"}, {"purl": "pkg:npm/react@19.0.0"}],'
            b' "dependencies": [{"ref": "pkg:npm/dependency@1"}]}',
            id="CycloneDX JSON",
        ),
        pytest.param(
            b'\n<?xml version="1.0"?><c:bom xmlns:c="http://cyclonedx.org/schema/bom/1.5">'
            b"<c:metadata><c:component><c:purl>pkg:npm/app@1</c:purl></c:component></c:metadata>"
            b"<c:components><c:component><c:purl>pkg:pypi/django@3.2.25</c:purl>"
            b"<c:pedigree><c:ancestors><c:component><c:purl>pkg:npm/old@1</c:purl></c:component></c:ancestors></c:pedigree>"
            b"<c:components><c:component><c:version>12.2.17</c:version>"
            b"<c:purl>pkg:npm/%40angular/core</c:purl></c:component></c:components></c:component>"
            b"<c:component><c:purl>pkg:npm/react@19.0.0</c:purl></c:component></c:components></c:bom>",
            id="CycloneDX XML",
        ),
        pytest.param(
            b'{"spdxVersion": "SPDX-2.3", "packages": ['
            b'{"externalRefs": [{"referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:x"},'
            b' {"referenceType": "purl", "referenceLocator": "pkg:pypi/django@3.2.25"}]},'
            b' {"versionInfo": "12.2.17", "externalRefs": [{"referenceType": "purl",'
            b' "referenceLocator": "pkg:npm/%40angular/core"}]},'
            b' {"externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/react@19.0.0"}]}]}',
            id="SPDX JSON",
        ),
        pytest.param(
            b"spdxVersion: SPDX-2.3\npackages:\n- externalRefs:\n"
            b"  - referenceType: purl\n    referenceLocator: pkg:pypi/django@3.2.25\n"
            b'- {"externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/%40angular/core@12.2.17"}]}\n'
            b"- externalRefs:\n  - referenceLocator: 'pkg:npm/react@19.0.0'\n"
            b"  - referenceLocator: cpe:2.3:a:x\n",
            id="SPDX YAML",
        ),
        pytest.param(
            b"SPDXVersion: SPDX-2.3\r\nExternalRef: PACKAGE-MANAGER purl pkg:pypi/django@3.2.25\r\n"
            b"ExternalRef: SECURITY cpe23Type cpe:2.3:a:x\r\n"
            b"ExternalRef: PACKAGE_MANAGER purl pkg:npm/%40angular/core@12.2.17\r\n"
            b"ExternalRef: PACKAGE-MANAGER purl pkg:npm/react@19.0.0\r\n",
            id="SPDX tag-value",
        ),
    ],
)
def testExtractPackageUrls_whenContentIsSbom_returnsComponentPackageUrls(
    content: bytes,
) -> None:
    """Every format yields the component package URLs in order without duplicates."""
    assert sbom.extract_package_urls(content) == [
        "pkg:pypi/django@3.2.25",
        "pkg:npm/%40angular/core@12.2.17",
        "pkg:npm/react@19.0.0",
    ]


@pytest.mark.parametrize(
    "purl, version, expected",
    [
        ("pkg:npm/%40angular/core", "12.0.0", "pkg:npm/%40angular/core@12.0.0"),
        ("pkg:npm/@angular/core", "12.0.0", "pkg:npm/@angular/core@12.0.0"),
        ("pkg:generic/a?arch=x", "1.0", "pkg:generic/a@1.0?arch=x"),
        ("pkg:generic/a@2.0", "1.0", "pkg:generic/a@2.0"),
        ("pkg:generic/a", "1 0?", "pkg:generic/a@1%200%3F"),
        ("pkg:generic/a", "", "pkg:generic/a"),
    ],
)
def testExtractPackageUrls_whenPackageUrlHasNoVersion_appendsComponentVersion(
    purl: str, version: str, expected: str
) -> None:
    """The component version completes a package URL that has none."""
    content = json.dumps(
        {"bomFormat": "CycloneDX", "components": [{"purl": purl, "version": version}]}
    ).encode()

    assert sbom.extract_package_urls(content) == [expected]


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"django==3.2.1\n",
        b'{"bomFormat": "CycloneDX"',
        b'{"bomFormat": "CycloneDX", "components": {"purl": "pkg:npm/a@1"}}',
        b'{"bomFormat": "CycloneDX", "components": [null, 1, "a", [], {"purl": 1}, {"components": 1}]}',
        b'{"spdxVersion": "SPDX-2.3", "packages": null}',
        pytest.param(
            b'{"spdxVersion": "SPDX-2.3", "packages": [1, {"externalRefs": 1},'
            b' {"externalRefs": [null, {"referenceType": "purl", "referenceLocator": null}]}]}',
            id="SPDX JSON wrong types",
        ),
        b'<bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components>',
        b'<?xml version="1.0" encoding="unknown"?><bom xmlns="http://cyclonedx.org/schema/bom/1.5"></bom>',
        b"spdxVersion: SPDX-2.3\nreferenceLocator:\n",
        b"SPDXVersion: SPDX-2.3\nExternalRef: PACKAGE-MANAGER purl\n",
    ],
)
def testExtractPackageUrls_whenContentIsMalformed_returnsNothing(
    content: bytes,
) -> None:
    """Invalid documents and wrong types are skipped."""
    assert sbom.extract_package_urls(content) == []


def testExtractPackageUrls_whenPackageUrlHoldsSurrogate_returnsEncodableText() -> None:
    """A lone surrogate is replaced."""
    content = (
        b'{"bomFormat": "CycloneDX", "components": [{"purl": "pkg:npm/a\\ud800"}]}'
    )

    assert sbom.extract_package_urls(content) == ["pkg:npm/a?"]
