"""Unittests for the package URL helpers."""

import pytest

from agent import package_url


@pytest.mark.parametrize(
    "url, name, version",
    [
        ("pkg:pypi/django@3.2.25", "pkg:pypi/django", "3.2.25"),
        ("pkg:npm/@angular/core", "pkg:npm/@angular/core", None),
        ("pkg:npm/%40angular/core@12.2.17", "pkg:npm/@angular/core", "12.2.17"),
        ("pkg:npm/a@", "pkg:npm/a", None),
        (
            "pkg:maven/org.apache/commons@1.0?type=jar#sub/path",
            "pkg:maven/org.apache/commons",
            "1.0",
        ),
        ("pkg:deb/debian/curl@7.50.3-1%2Bb1", "pkg:deb/debian/curl", "7.50.3-1+b1"),
    ],
)
def testSplit_always_returnsDecodedPackageAndVersion(
    url: str, name: str, version: str | None
) -> None:
    """The package part and the version come out decoded, without qualifiers or subpath."""
    assert package_url.split(url) == (name, version)


@pytest.mark.parametrize(
    "name, normalized_name",
    [
        ("pkg:PyPI/Django", "pkg:pypi/django"),
        ("pkg:pypi/Zope.Interface_X", "pkg:pypi/zope-interface-x"),
        ("pkg:pypi/zope__interface-.x", "pkg:pypi/zope-interface-x"),
        ("pkg:NPM/@Angular/Core_x", "pkg:npm/@angular/core_x"),
    ],
)
def testNormalizeName_always_returnsComparisonForm(
    name: str, normalized_name: str
) -> None:
    """Names are lowercased and only PyPI names get their separators normalised."""
    assert package_url.normalize_name(name) == normalized_name


@pytest.mark.parametrize(
    "url, version, versioned_url",
    [
        ("pkg:pypi/django", "3.2.25", "pkg:pypi/django@3.2.25"),
        ("pkg:pypi/django@", "3.2.25", "pkg:pypi/django@3.2.25"),
        ("pkg:pypi/django@4.2", "3.2.25", "pkg:pypi/django@4.2"),
        ("pkg:pypi/django", "", "pkg:pypi/django"),
        ("pkg:npm/@angular/core", "12.2.17", "pkg:npm/@angular/core@12.2.17"),
        (
            "pkg:maven/org.apache/commons?type=jar#sub/path",
            "1.0",
            "pkg:maven/org.apache/commons@1.0?type=jar#sub/path",
        ),
        ("pkg:deb/debian/curl", "1:7.5 b1+x", "pkg:deb/debian/curl@1:7.5%20b1+x"),
    ],
)
def testAddVersion_always_returnsPackageUrlCarryingAVersion(
    url: str, version: str, versioned_url: str
) -> None:
    """The encoded version goes before qualifiers and subpath, and an existing version is kept."""
    assert package_url.add_version(url, version) == versioned_url
