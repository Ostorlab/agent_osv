"""Read and complete package URLs."""

import re
from urllib import parse

VERSION_SAFE_CHARACTERS = ":+"
PYPI_SEPARATORS_PATTERN = re.compile(r"[-_.]+")


def _split_suffix(package_url: str) -> tuple[str, str]:
    """Split a package URL before its qualifiers and subpath."""
    ends = [index for index in map(package_url.find, "?#") if index != -1]
    end = min(ends, default=len(package_url))
    return package_url[:end], package_url[end:]


def split(package_url: str) -> tuple[str, str | None]:
    """Split a package URL into its package part and its version.

    Qualifiers and subpath are dropped and both parts are percent-decoded.

    Args:
        package_url: The package URL.

    Returns:
        The package URL without version, and the version or None when it has none.
    """
    body, _ = _split_suffix(package_url)
    at_index = body.rfind("@")
    if at_index > body.rfind("/"):
        name = body[:at_index]
        version = parse.unquote(body[at_index + 1 :])
    else:
        name = body
        version = ""
    return parse.unquote(name), version if version != "" else None


def normalize_name(name: str) -> str:
    """Return the form under which package URLs without version are compared.

    Args:
        name: A percent-decoded package URL without version.

    Returns:
        The lowercase package URL, with the PyPI name normalised.
    """
    lowercase_name = name.lower()
    if lowercase_name.startswith("pkg:pypi/") is True:
        return PYPI_SEPARATORS_PATTERN.sub("-", lowercase_name)
    return lowercase_name


def add_version(package_url: str, version: str) -> str:
    """Return the package URL with the version, unless it already has one.

    Args:
        package_url: The package URL.
        version: The version to add.

    Returns:
        The package URL carrying a version, unchanged when the given version is empty.
    """
    if version == "" or split(package_url)[1] is not None:
        return package_url
    body, suffix = _split_suffix(package_url)
    quoted_version = parse.quote(
        version, safe=VERSION_SAFE_CHARACTERS, errors="replace"
    )
    return f"{body.removesuffix('@')}@{quoted_version}{suffix}"
