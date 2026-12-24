"""Find the components whose release is past its end of life, from endoflife.date data.

The data is the gzipped JSON file built by `agent.end_of_life.update`.
"""

import dataclasses
import datetime
import functools
import gzip
import json
import pathlib

from agent import package_url

DATA_PATH = pathlib.Path(__file__).parent / "data" / "endoflife.json.gz"

MAX_SUPPORTED_RELEASES = 5
VERSION_SEPARATORS = (".", "-", "+")


@dataclasses.dataclass(frozen=True)
class Release:
    """One release of a product."""

    name: str
    release_date: datetime.date | None
    eol: datetime.date | None
    ended: bool

    def is_past_end_of_life(self, on: datetime.date) -> bool:
        """Whether the end-of-life date is before the day, or the release has ended when it has no date."""
        if self.eol is not None:
            return self.eol < on
        return self.ended


@dataclasses.dataclass(frozen=True)
class Product:
    """A product and its releases, newest first."""

    name: str
    label: str
    releases: tuple[Release, ...]


@dataclasses.dataclass
class Finding:
    """A product release past its end of life and the components that use it."""

    product_name: str
    product_label: str
    release_name: str
    eol: datetime.date | None
    supported_release_names: list[str]
    components: list[str]


def _parse_date(value: str | None) -> datetime.date | None:
    """Parse an ISO date of the data file."""
    if value is None:
        return None
    return datetime.date.fromisoformat(value)


@functools.cache
def _load_products(path: pathlib.Path) -> dict[str, Product]:
    """Read the data file once and index its products by package URL."""
    document = json.loads(gzip.decompress(path.read_bytes()))
    products: dict[str, Product] = {}
    for item in document["products"]:
        product = Product(
            name=item["name"],
            label=item["label"],
            releases=tuple(
                Release(
                    name=release["name"],
                    release_date=_parse_date(release["release_date"]),
                    eol=_parse_date(release["eol"]),
                    ended=release["ended"],
                )
                for release in item["releases"]
            ),
        )
        for url in item["package_urls"]:
            products[url] = product
    return products


def _match_release(product: Product, version: str) -> Release | None:
    """Return the release with the longest name the version belongs to."""
    matching = [
        release
        for release in product.releases
        if version == release.name
        or version.startswith(
            tuple(release.name + separator for separator in VERSION_SEPARATORS)
        )
        is True
    ]
    return max(matching, key=lambda release: len(release.name), default=None)


def _list_supported_releases(
    product: Product, used: Release, on: datetime.date
) -> list[str]:
    """Return the names of the releases newer than the used one that are out and not past their end of life."""
    newer_releases = product.releases[: product.releases.index(used)]
    return [
        release.name
        for release in newer_releases
        if release.release_date is not None
        and release.release_date <= on
        and release.is_past_end_of_life(on) is False
    ][:MAX_SUPPORTED_RELEASES]


def find_end_of_life(package_urls: list[str], on: datetime.date) -> list[Finding]:
    """Find the components whose release is past its end of life.

    Components without a version, of an unknown product or of an unknown release are ignored.

    Args:
        package_urls: Package URLs of the components.
        on: The day the releases are checked against.

    Returns:
        One finding per product release, in the order of the first component of each.
    """
    products = _load_products(DATA_PATH)
    findings: dict[tuple[str, str], Finding] = {}
    for component in package_urls:
        name, version = package_url.split(component)
        product = products.get(package_url.normalize_name(name))
        if product is None or version is None:
            continue
        release = _match_release(product, version.removeprefix("v"))
        if release is None or release.is_past_end_of_life(on) is False:
            continue
        key = (product.name, release.name)
        if key not in findings:
            findings[key] = Finding(
                product_name=product.name,
                product_label=product.label,
                release_name=release.name,
                eol=release.eol,
                supported_release_names=_list_supported_releases(product, release, on),
                components=[],
            )
        findings[key].components.append(component)
    return list(findings.values())
