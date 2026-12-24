"""Read the upstream release out of the version a distribution gives a package."""

import re

UPSTREAM_PATTERN = re.compile(
    r"(?P<numbers>\d+(?:\.\d+)*)(?P<letter>z?[a-z](?![a-z0-9]))?"
)

UpstreamKey = tuple[tuple[int, ...], str]


def parse_upstream(version: str) -> UpstreamKey | None:
    """The sort key of an upstream version, None when the string does not start with a number.

    The key holds the numbers and the patch letter (`1.1.1w`). Anything after them, such as a patch level or a
    pre-release, is left out, so two versions that only differ there compare as equal. Trailing zeros are dropped:
    `1.3.0` equals `1.3`.
    """
    match = UPSTREAM_PATTERN.match(version)
    if match is None:
        return None
    numbers = [int(number) for number in match["numbers"].split(".")]
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()
    return tuple(numbers), match["letter"] or ""


def parse_packaged(version: str) -> UpstreamKey | None:
    """The sort key of the upstream release a distribution version packages.

    The epoch and the distribution revision are left out: `1:1.1.4-10` packages `1.1.4`. A Debian version that names
    the release it really ships, such as `1:1.3.dfsg+really1.3.2-1`, packages that one.
    """
    without_epoch = version.split(":", 1)[-1]
    without_revision = without_epoch.rsplit("-", 1)[0]
    return parse_upstream(without_revision.rsplit("+really", 1)[-1])
