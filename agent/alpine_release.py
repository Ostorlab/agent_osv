"""Identify the Alpine release an apk belongs to from the package indexes the releases publish.

An .apk does not name its release, but every release publishes an `APKINDEX.tar.gz` per repository listing the origin
and the full `pkgver-rN` version of each package it ships. Only the current revision is listed, and a release raises
the revision of a package as it patches it: the release of an apk is one that ships the same `pkgver` at the same or a
higher revision.
"""

import io
import logging
import re
import tarfile
import zlib

import requests

APKINDEX_URL = "https://dl-cdn.alpinelinux.org/alpine/{release}/{repository}/{arch}/APKINDEX.tar.gz"
INDEX_ARCH = "x86_64"
INDEX_REPOSITORIES = ("main", "community")
INDEX_FILE_NAME = "APKINDEX"
INDEX_TIMEOUT_SECONDS = 15

VERSION_PATTERN = re.compile(
    r"(?P<numbers>\d+(?:\.\d+)*)(?P<letter>[a-z]?)"
    r"(?P<suffixes>(?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)"
    r"(?:-r(?P<revision>\d+))?"
)
SUFFIX_PATTERN = re.compile(r"_([a-z]+)(\d*)")
SUFFIX_RANKS = {
    "alpha": -4,
    "beta": -3,
    "pre": -2,
    "rc": -1,
    "cvs": 1,
    "svn": 2,
    "git": 3,
    "hg": 4,
    "p": 5,
}

VersionKey = tuple[tuple[int, ...], str, tuple[tuple[int, int], ...], int]

logger = logging.getLogger(__name__)

PackageIndex = dict[str, set[str]]

_RELEASE_INDEXES: dict[str, PackageIndex] = {}


def parse_version(version: str) -> VersionKey | None:
    """The sort key of an apk `pkgver-rN` version, None when the string is not one."""
    match = VERSION_PATTERN.fullmatch(version)
    if match is None:
        return None
    suffixes = [
        (SUFFIX_RANKS[name], int(number or "0"))
        for name, number in SUFFIX_PATTERN.findall(match["suffixes"])
    ]
    return (
        tuple(int(number) for number in match["numbers"].split(".")),
        match["letter"],
        (*suffixes, (0, 0)),
        int(match["revision"] or "0"),
    )


def _parse_index(content: bytes) -> PackageIndex:
    """The versions listed by an `APKINDEX.tar.gz` archive for each origin."""
    packages: PackageIndex = {}
    with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as archive:
        member = archive.extractfile(INDEX_FILE_NAME)
        if member is None:
            return {}
        text = member.read().decode("utf-8", errors="replace")
    for block in text.split("\n\n"):
        fields: dict[str, str] = {}
        for line in block.splitlines():
            key, separator, value = line.partition(":")
            if separator == ":" and key in ("P", "o", "V"):
                fields[key] = value
        version = fields.get("V")
        origin = fields.get("o", fields.get("P"))
        if version is not None and origin is not None:
            packages.setdefault(origin, set()).add(version)
    return packages


def _load_release_index(release: str) -> PackageIndex:
    """The package versions of a release, downloaded once per process.

    A repository that cannot be fetched or read ends the download: the packages read before it are kept, and the
    release is not asked again.
    """
    cached = _RELEASE_INDEXES.get(release)
    if cached is not None:
        return cached
    packages: PackageIndex = {}
    for repository in INDEX_REPOSITORIES:
        url = APKINDEX_URL.format(
            release=release, repository=repository, arch=INDEX_ARCH
        )
        try:
            response = requests.get(url, timeout=INDEX_TIMEOUT_SECONDS)
            response.raise_for_status()
            for origin, versions in _parse_index(response.content).items():
                packages.setdefault(origin, set()).update(versions)
        except (
            requests.RequestException,
            tarfile.TarError,
            zlib.error,
            EOFError,
            KeyError,
            OSError,
        ) as e:
            logger.warning("Could not read the Alpine index %s: %s", url, e)
            break
    _RELEASE_INDEXES[release] = packages
    return packages


def find_release(origin: str, version: str, releases: list[str]) -> str | None:
    """The release of `releases` the package most likely comes from, None when none ships its `pkgver`.

    A release qualifies when it ships the same `pkgver` at the same or a higher revision. The closest revision wins,
    and the newest release when several ship that one.

    Args:
        origin: The origin package name.
        version: The full version, `-rN` revision included.
        releases: Release names such as `v3.20`, oldest first.
    """
    version_key = parse_version(version)
    if version_key is None:
        return None
    *package_version, revision = version_key
    closest_release: str | None = None
    closest_revision: int | None = None
    for release in reversed(releases):
        for listed_version in _load_release_index(release).get(origin, set()):
            listed_key = parse_version(listed_version)
            if listed_key is None:
                continue
            *listed_package_version, listed_revision = listed_key
            if listed_package_version != package_version or listed_revision < revision:
                continue
            if listed_revision == revision:
                return release
            if closest_revision is None or listed_revision < closest_revision:
                closest_release = release
                closest_revision = listed_revision
    return closest_release
