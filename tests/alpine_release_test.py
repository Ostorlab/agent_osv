"""Unit tests for the Alpine release detection."""

import functools
import io
import tarfile

import pytest
import requests
from pytest_mock import plugin

from agent import alpine_release

RELEASES = ["v3.19", "v3.20", "v3.21"]


def _build_index_archive(
    entries: list[tuple[str, str, str]], member_name: str = "APKINDEX"
) -> bytes:
    """An `APKINDEX.tar.gz` listing `(package, origin, version)` entries."""
    text = "".join(
        f"C:Q1abc=\nP:{name}\nV:{version}\no:{origin}\n\n"
        for name, origin, version in entries
    )
    data = text.encode()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        info = tarfile.TarInfo(member_name)
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _serve_index(
    indexes: dict[str, list[tuple[str, str, str]]], url: str, timeout: int
) -> requests.Response:
    """Answer an index download with the entries of the release in the URL, empty for the community repository."""
    response = requests.Response()
    response.status_code = 200
    entries = indexes.get(url.split("/")[4], []) if "/main/" in url else []
    response._content = _build_index_archive(entries)
    return response


def _mock_indexes(
    mocker: plugin.MockerFixture, indexes: dict[str, list[tuple[str, str, str]]]
) -> None:
    """Serve the given entries as the main index of each release."""
    mocker.patch(
        "agent.alpine_release.requests.get",
        side_effect=functools.partial(_serve_index, indexes),
    )


def testFindReleases_whenSeveralReleasesShipTheVersion_returnsThemOldestFirst(
    mocker: plugin.MockerFixture,
) -> None:
    """Every release shipping the revision is returned."""
    entry = ("curl", "curl", "8.14.1-r2")
    _mock_indexes(mocker, {"v3.19": [entry], "v3.20": [entry]})

    releases = alpine_release.find_releases("curl", "8.14.1-r2", RELEASES)

    assert releases == ["v3.19", "v3.20"]


def testFindReleases_whenOnlyAnOlderReleaseShipsTheVersion_returnsIt(
    mocker: plugin.MockerFixture,
) -> None:
    """The release is the one whose index lists the exact revision."""
    _mock_indexes(
        mocker,
        {
            "v3.19": [("curl", "curl", "8.12.1-r0")],
            "v3.21": [("curl", "curl", "8.14.1-r3")],
        },
    )

    releases = alpine_release.find_releases("curl", "8.12.1-r0", RELEASES)

    assert releases == ["v3.19"]


def testFindReleases_whenSubpackageListsTheOrigin_matchesOnOrigin(
    mocker: plugin.MockerFixture,
) -> None:
    """A fingerprint carries the origin name, which a subpackage entry shares with its parent."""
    _mock_indexes(mocker, {"v3.20": [("curl-dev", "curl", "8.14.1-r2")]})

    releases = alpine_release.find_releases("curl", "8.14.1-r2", RELEASES)

    assert releases == ["v3.20"]


def testFindReleases_whenNoIndexListsTheVersion_returnsNoRelease(
    mocker: plugin.MockerFixture,
) -> None:
    """A version newer than every index, or of another upstream release, identifies no release."""
    _mock_indexes(
        mocker,
        {
            "v3.20": [("curl", "curl", "8.14.1-r2")],
            "v3.21": [("curl", "curl", "8.17.0-r5")],
        },
    )

    releases = alpine_release.find_releases("curl", "8.14.1-r3", RELEASES)

    assert releases == []


def testFindReleases_whenThePackageIsOutdated_returnsTheReleaseShippingAHigherRevision(
    mocker: plugin.MockerFixture,
) -> None:
    """An index lists the current revision only, so an older revision of the same version matches it."""
    _mock_indexes(
        mocker,
        {
            "v3.19": [("openssh", "openssh", "9.6_p1-r3")],
            "v3.20": [("openssh", "openssh", "9.7_p1-r6")],
            "v3.21": [("openssh", "openssh", "9.9_p2-r1")],
        },
    )

    releases = alpine_release.find_releases("openssh", "9.7_p1-r5", RELEASES)

    assert releases == ["v3.20"]


@pytest.mark.parametrize(
    "version,expected",
    [
        ("1.36.1-r5", ["v3.19", "v3.20"]),
        ("1.36.1-r21", ["v3.19", "v3.20"]),
        ("1.36.1-r25", ["v3.20"]),
        ("1.36.1-r32", []),
    ],
)
def testFindReleases_whenSeveralReleasesShipAHigherRevision_returnsEveryOne(
    mocker: plugin.MockerFixture, version: str, expected: list[str]
) -> None:
    """An outdated package fits every release shipping its version at its revision or higher."""
    _mock_indexes(
        mocker,
        {
            "v3.19": [("busybox", "busybox", "1.36.1-r21")],
            "v3.20": [("busybox", "busybox", "1.36.1-r31")],
            "v3.21": [("busybox", "busybox", "1.37.0-r15")],
        },
    )

    releases = alpine_release.find_releases("busybox", version, RELEASES)

    assert releases == expected


def testFindReleases_whenIndexDownloadFails_returnsNoRelease(
    mocker: plugin.MockerFixture,
) -> None:
    """An unreachable mirror falls back to no answer."""
    mocker.patch(
        "agent.alpine_release.requests.get",
        side_effect=requests.ConnectionError("down"),
    )

    releases = alpine_release.find_releases("curl", "8.14.1-r2", RELEASES)

    assert releases == []


def testFindReleases_whenTheVersionIsNotAnApkVersion_returnsNoRelease(
    mocker: plugin.MockerFixture,
) -> None:
    """A string that does not parse as an apk version fits no release."""
    _mock_indexes(mocker, {"v3.20": [("curl", "curl", "8.14.1-r2")]})

    releases = alpine_release.find_releases("curl", "latest", RELEASES)

    assert releases == []


def testFindReleases_whenCalledTwice_downloadsEachIndexOnce(
    mocker: plugin.MockerFixture,
) -> None:
    """Indexes are cached for the life of the process."""
    _mock_indexes(mocker, {"v3.20": [("curl", "curl", "8.14.1-r2")]})

    alpine_release.find_releases("curl", "8.14.1-r2", RELEASES)
    calls = alpine_release.requests.get.call_count  # type: ignore[attr-defined]
    alpine_release.find_releases("curl", "8.14.1-r2", RELEASES)

    assert alpine_release.requests.get.call_count == calls  # type: ignore[attr-defined]


def testFindReleases_whenIndexDownloadFailedBefore_doesNotRetryIt(
    mocker: plugin.MockerFixture,
) -> None:
    """A release whose index failed to download is skipped by later lookups."""
    get = mocker.patch(
        "agent.alpine_release.requests.get",
        side_effect=requests.ConnectionError("down"),
    )

    alpine_release.find_releases("curl", "8.14.1-r2", RELEASES)
    calls = get.call_count
    alpine_release.find_releases("curl", "8.14.1-r2", RELEASES)

    assert get.call_count == calls
    assert calls == len(RELEASES)


@pytest.mark.parametrize(
    "content",
    [
        _build_index_archive([], member_name="DESCRIPTION"),
        _build_index_archive([("curl", "curl", "8.14.1-r2")] * 2000)[:100],
    ],
    ids=["missing_index_member", "truncated_download"],
)
def testFindReleases_whenIndexArchiveIsUnreadable_returnsNoRelease(
    mocker: plugin.MockerFixture, content: bytes
) -> None:
    """A download without a readable index identifies no release."""
    response = requests.Response()
    response.status_code = 200
    response._content = content
    mocker.patch("agent.alpine_release.requests.get", return_value=response)

    releases = alpine_release.find_releases("curl", "8.14.1-r2", RELEASES)

    assert releases == []


def testFindReleases_whenCommunityDownloadFails_keepsTheMainPackages(
    mocker: plugin.MockerFixture,
) -> None:
    """Packages read from `main` still identify their release."""
    main = requests.Response()
    main.status_code = 200
    main._content = _build_index_archive([("curl", "curl", "8.14.1-r2")])
    mocker.patch(
        "agent.alpine_release.requests.get",
        side_effect=[main, requests.ConnectionError("down")],
    )

    releases = alpine_release.find_releases("curl", "8.14.1-r2", ["v3.20"])

    assert releases == ["v3.20"]


@pytest.mark.parametrize(
    ("older", "newer"),
    [
        ("8.14.1-r9", "8.14.1-r10"),
        ("8.14.1", "8.14.1-r1"),
        ("8.9.0-r0", "8.14.0-r0"),
        ("1.1.1-r0", "1.1.1a-r0"),
        ("2.42_rc1-r0", "2.42-r0"),
        ("2.42_alpha1-r0", "2.42_beta1-r0"),
        ("9.7-r3", "9.7_p1-r0"),
        ("9.7_git20240101-r0", "9.7_p1-r0"),
        ("9.7_p1-r3", "9.7_p1-r4"),
        ("20240226-r0", "20240705-r0"),
    ],
)
def testParseVersion_whenVersionsAreValid_ordersThemLikeApk(
    older: str, newer: str
) -> None:
    """Numbers, letters, suffixes and revisions are compared in the order apk uses."""
    older_key = alpine_release.parse_version(older)
    newer_key = alpine_release.parse_version(newer)

    assert older_key is not None
    assert newer_key is not None
    assert older_key < newer_key


def testParseVersion_whenRevisionIsMissing_readsItAsRevisionZero() -> None:
    """A version without a revision equals its `-r0` form."""
    assert alpine_release.parse_version("8.14.1") == alpine_release.parse_version(
        "8.14.1-r0"
    )


@pytest.mark.parametrize("version", ["", "latest", "8.14.1-4", "8.14_final1", "."])
def testParseVersion_whenVersionIsNotAnApkOne_returnsNone(version: str) -> None:
    """A string that is not an apk version has no sort key."""
    assert alpine_release.parse_version(version) is None
