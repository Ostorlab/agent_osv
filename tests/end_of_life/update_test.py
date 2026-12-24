"""Unittests for the end-of-life data update."""

import gzip
import json
import pathlib
from typing import Any

import pytest
import requests
import requests_mock as rq_mock

from agent.end_of_life import update


def testUpdate_whenApiReturnsProducts_keepsUsablePackageUrls(
    end_of_life_data: pathlib.Path,
) -> None:
    """Distribution and ambiguous package URLs are dropped with the products left without any."""
    document = json.loads(gzip.decompress(end_of_life_data.read_bytes()))

    products = {product["name"]: product for product in document["products"]}
    assert sorted(products) == [
        "angular",
        "django",
        "laravel",
        "log4j",
        "spring-boot",
        "zope",
    ]
    assert products["django"]["package_urls"] == ["pkg:pypi/django"]
    assert products["angular"]["package_urls"] == ["pkg:npm/@angular/core"]
    assert products["angular"]["releases"] == [
        {
            "name": "12",
            "release_date": "2021-05-13",
            "eol": "2022-11-12",
            "ended": True,
        }
    ]


def testUpdate_whenRunTwice_writesTheSameBytes(
    end_of_life_data: pathlib.Path, tmp_path: pathlib.Path
) -> None:
    """The data file is deterministic."""
    second = tmp_path / "second.json.gz"

    update.update(second)

    assert second.read_bytes() == end_of_life_data.read_bytes()


@pytest.mark.parametrize(
    "status_code, payload, error",
    [(500, {"result": []}, requests.HTTPError), (200, {"result": []}, ValueError)],
)
def testUpdate_whenApiFails_raisesAndWritesNothing(
    requests_mock: rq_mock.mocker.Mocker,
    tmp_path: pathlib.Path,
    status_code: int,
    payload: dict[str, Any],
    error: type[Exception],
) -> None:
    """An error status or an empty answer writes no file."""
    requests_mock.get(update.API_URL, status_code=status_code, json=payload)
    output = tmp_path / "endoflife.json.gz"

    with pytest.raises(error):
        update.update(output)

    assert output.exists() is False
