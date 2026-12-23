"""Identify the Alpine release an apk belongs to from the package indexes the releases publish.

An .apk does not name its release, but every release publishes an `APKINDEX.tar.gz` per repository listing the origin
and the full `pkgver-rN` version of each package it ships. An exact origin and version match pins the release. When
several releases ship the same revision, the newest one is returned.
"""

import io
import logging
import math
import re
import tarfile
import time
import zlib

import requests

APKINDEX_URL = "https://dl-cdn.alpinelinux.org/alpine/{release}/{repository}/{arch}/APKINDEX.tar.gz"
INDEX_ARCH = "x86_64"
INDEX_REPOSITORIES = ("main", "community")
INDEX_FILE_NAME = "APKINDEX"
INDEX_TIMEOUT_SECONDS = 15
INDEX_RETRY_SECONDS = 900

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

_RELEASE_INDEXES: dict[str, tuple[frozenset[tuple[str, str]], float]] = {}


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


def _parse_index(content: bytes) -> frozenset[tuple[str, str]]:
    """The `(origin, version)` pairs listed by an `APKINDEX.tar.gz` archive."""
    packages: set[tuple[str, str]] = set()
    with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as archive:
        member = archive.extractfile(INDEX_FILE_NAME)
        if member is None:
            return frozenset()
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
            packages.add((origin, version))
    return frozenset(packages)


def _load_release_index(release: str) -> frozenset[tuple[str, str]]:
    """The packages of a release, downloaded once per process when every repository is read.

    A repository that cannot be fetched or read ends the download: the packages read before it are kept, and the
    release is downloaded again by the first lookup after `INDEX_RETRY_SECONDS`.
    """
    cached = _RELEASE_INDEXES.get(release)
    if cached is not None and time.monotonic() < cached[1]:
        return cached[0]
    expires_at = math.inf
    packages: set[tuple[str, str]] = set()
    for repository in INDEX_REPOSITORIES:
        url = APKINDEX_URL.format(
            release=release, repository=repository, arch=INDEX_ARCH
        )
        try:
            response = requests.get(url, timeout=INDEX_TIMEOUT_SECONDS)
            response.raise_for_status()
            packages.update(_parse_index(response.content))
        except (
            requests.RequestException,
            tarfile.TarError,
            zlib.error,
            EOFError,
            KeyError,
            OSError,
        ) as e:
            logger.warning("Could not read the Alpine index %s: %s", url, e)
            expires_at = time.monotonic() + INDEX_RETRY_SECONDS
            break
    index = frozenset(packages)
    _RELEASE_INDEXES[release] = (index, expires_at)
    return index


def find_release(origin: str, version: str, releases: list[str]) -> str | None:
    """The newest release of `releases` whose index lists the package at exactly this version, None when none does.

    Args:
        origin: The origin package name.
        version: The full version, `-rN` revision included.
        releases: Release names such as `v3.20`, oldest first.
    """
    for release in reversed(releases):
        index = _load_release_index(release)
        if (origin, version) in index:
            return release
    return None
