"""Unit tests for the upstream release read out of a distribution version."""

import pytest

from agent import distribution_version


@pytest.mark.parametrize(
    "packaged,upstream",
    [
        ("1:1.1.4-10", "1.1.4"),
        ("1:1.2.11.dfsg-4.1", "1.2.11"),
        ("1:1.3.dfsg+really1.3.2-1", "1.3.2"),
        ("1.1.1n-0+deb11u5", "1.1.1n"),
        ("1:9.7p1-7", "9.7"),
        ("1.11.1-r4", "1.11.1"),
        ("7:5.1.6-0+deb12u1", "5.1.6"),
        ("1.3-2", "1.3.0"),
    ],
)
def testParsePackaged_whenDistributionVersion_equalsTheUpstreamRelease(
    packaged: str, upstream: str
) -> None:
    """The epoch, the revision and the repack suffix do not change the release a version packages."""
    key = distribution_version.parse_packaged(packaged)

    assert key is not None
    assert key == distribution_version.parse_upstream(upstream)


@pytest.mark.parametrize(
    "older,newer",
    [
        ("1.0.2", "1.0.2k"),
        ("1.0.2k", "1.0.2zg"),
        ("1.0.2zg", "1.1.1"),
        ("1.9", "1.10"),
        ("1.3.2", "3.0"),
    ],
)
def testParseUpstream_whenVersionsAreValid_ordersThemByRelease(
    older: str, newer: str
) -> None:
    """Numbers compare as numbers, and the patch letters of a release come after it in order."""
    older_key = distribution_version.parse_upstream(older)
    newer_key = distribution_version.parse_upstream(newer)

    assert older_key is not None
    assert newer_key is not None
    assert older_key < newer_key


@pytest.mark.parametrize("version", ["", "latest", "v"])
def testParseUpstream_whenVersionHasNoNumber_returnsNone(version: str) -> None:
    """A string that does not start with a number has no sort key."""
    assert distribution_version.parse_upstream(version) is None
