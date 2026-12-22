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


def testFindRelease_whenSeveralReleasesShipTheVersion_returnsTheNewest(
    mocker: plugin.MockerFixture,
) -> None:
    """The same revision in two releases resolves to the newest one."""
    entry = ("curl", "curl", "8.14.1-r2")
    _mock_indexes(mocker, {"v3.19": [entry], "v3.20": [entry]})

    release = alpine_release.find_release("curl", "8.14.1-r2", RELEASES)

    assert release == "v3.20"


def testFindRelease_whenOnlyAnOlderReleaseShipsTheVersion_returnsIt(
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

    release = alpine_release.find_release("curl", "8.12.1-r0", RELEASES)

    assert release == "v3.19"


def testFindRelease_whenSubpackageListsTheOrigin_matchesOnOrigin(
    mocker: plugin.MockerFixture,
) -> None:
    """A fingerprint carries the origin name, which a subpackage entry shares with its parent."""
    _mock_indexes(mocker, {"v3.20": [("curl-dev", "curl", "8.14.1-r2")]})

    release = alpine_release.find_release("curl", "8.14.1-r2", RELEASES)

    assert release == "v3.20"


def testFindRelease_whenNoIndexListsTheVersion_returnsNone(
    mocker: plugin.MockerFixture,
) -> None:
    """A revision absent from every index identifies no release."""
    _mock_indexes(mocker, {"v3.20": [("curl", "curl", "8.14.1-r2")]})

    release = alpine_release.find_release("curl", "8.14.1-r1", RELEASES)

    assert release is None


def testFindRelease_whenIndexDownloadFails_returnsNone(
    mocker: plugin.MockerFixture,
) -> None:
    """An unreachable mirror falls back to no answer."""
    mocker.patch(
        "agent.alpine_release.requests.get",
        side_effect=requests.ConnectionError("down"),
    )

    release = alpine_release.find_release("curl", "8.14.1-r2", RELEASES)

    assert release is None


def testFindRelease_whenCalledTwice_downloadsEachIndexOnce(
    mocker: plugin.MockerFixture,
) -> None:
    """Indexes are cached for the life of the process."""
    _mock_indexes(mocker, {"v3.20": [("curl", "curl", "8.14.1-r2")]})

    alpine_release.find_release("curl", "8.14.1-r2", RELEASES)
    calls = alpine_release.requests.get.call_count  # type: ignore[attr-defined]
    alpine_release.find_release("curl", "8.14.1-r2", RELEASES)

    assert alpine_release.requests.get.call_count == calls  # type: ignore[attr-defined]


def testFindRelease_whenIndexDownloadFailedBefore_doesNotRetryIt(
    mocker: plugin.MockerFixture,
) -> None:
    """A release whose index failed to download is skipped by later lookups."""
    get = mocker.patch(
        "agent.alpine_release.requests.get",
        side_effect=requests.ConnectionError("down"),
    )

    alpine_release.find_release("curl", "8.14.1-r2", RELEASES)
    calls = get.call_count
    alpine_release.find_release("curl", "8.14.1-r2", RELEASES)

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
def testFindRelease_whenIndexArchiveIsUnreadable_returnsNone(
    mocker: plugin.MockerFixture, content: bytes
) -> None:
    """A download without a readable index identifies no release."""
    response = requests.Response()
    response.status_code = 200
    response._content = content
    mocker.patch("agent.alpine_release.requests.get", return_value=response)

    release = alpine_release.find_release("curl", "8.14.1-r2", RELEASES)

    assert release is None


def testFindRelease_whenCommunityDownloadFails_keepsTheMainPackages(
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

    release = alpine_release.find_release("curl", "8.14.1-r2", ["v3.20"])

    assert release == "v3.20"
