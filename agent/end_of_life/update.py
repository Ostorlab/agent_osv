"""Build `data/endoflife.json.gz` from endoflife.date.

    python -m agent.end_of_life.update

One request returns every product; only the products identified by a package URL that can be matched
are kept, with the fields the agent reads. Distribution package URLs are ignored because Linux distributions backport
security fixes to old versions, and OCI ones because their version is a digest.
"""

import collections
import datetime
import gzip
import json
import logging
import pathlib
from typing import Any

import requests

from agent import end_of_life, package_url

API_URL = "https://endoflife.date/api/v1/products/full"
REQUEST_TIMEOUT_SECONDS = 60
IGNORED_PACKAGE_TYPES = frozenset({"rpm", "deb", "apk", "alpm", "oci", "swid"})

logger = logging.getLogger(__name__)


def _select_package_urls(product: dict[str, Any]) -> set[str]:
    """Return the normalised package URLs of a product that components can be matched against."""
    urls: set[str] = set()
    for identifier in product["identifiers"]:
        if identifier["type"] != "purl" or identifier["id"].startswith("pkg:") is False:
            continue
        name = package_url.normalize_name(package_url.split(identifier["id"])[0])
        if name.removeprefix("pkg:").split("/")[0] not in IGNORED_PACKAGE_TYPES:
            urls.add(name)
    return urls


def build_document(
    products: list[dict[str, Any]], built_at: datetime.date
) -> dict[str, Any]:
    """Reduce the API products to the data file document.

    A package URL claimed by several products is dropped, and so is a product left without any.

    Args:
        products: The products returned by the API.
        built_at: The day the data was fetched.

    Returns:
        The data file document.
    """
    urls_by_product = [_select_package_urls(product) for product in products]
    claims = collections.Counter(url for urls in urls_by_product for url in urls)
    reduced_products = []
    for product, urls in zip(products, urls_by_product, strict=True):
        package_urls = sorted(url for url in urls if claims[url] == 1)
        if len(package_urls) == 0:
            continue
        reduced_products.append(
            {
                "name": product["name"],
                "label": product["label"],
                "package_urls": package_urls,
                "releases": [
                    {
                        "name": release["name"],
                        "release_date": release["releaseDate"],
                        "eol": release.get("eolFrom"),
                        "ended": release["isEol"] is True,
                    }
                    for release in product["releases"]
                ],
            }
        )
    return {
        "built_at": built_at.isoformat(),
        "products": sorted(reduced_products, key=lambda product: product["name"]),
    }


def update(output: pathlib.Path) -> None:
    """Fetch the products and write the data file.

    Args:
        output: Path of the data file.

    Raises:
        requests.HTTPError: The API answered with an error status.
        ValueError: The API returned no usable product.
    """
    response = requests.get(API_URL, timeout=REQUEST_TIMEOUT_SECONDS)
    response.raise_for_status()
    document = build_document(
        response.json()["result"], datetime.datetime.now(tz=datetime.UTC).date()
    )
    if len(document["products"]) == 0:
        raise ValueError("endoflife.date returned no usable product.")
    raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(gzip.compress(raw, compresslevel=9, mtime=0))
    logger.info(
        "%s: %d products, %d bytes",
        output,
        len(document["products"]),
        output.stat().st_size,
    )


def main() -> None:
    """Refresh the data file shipped with the agent."""
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    update(end_of_life.DATA_PATH)


if __name__ == "__main__":
    main()
