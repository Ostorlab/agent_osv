"""Unittests for the end-of-life matching."""

import datetime
import pathlib

import pytest

from agent import end_of_life

TODAY = datetime.date(2026, 12, 24)


def testFindEndOfLife_whenReleaseIsPastEndOfLife_returnsFinding(
    end_of_life_data: pathlib.Path,
) -> None:
    """A finding carries the release, its end-of-life date, the newer supported releases and the component."""
    findings = end_of_life.find_end_of_life(["pkg:pypi/django@3.2.25"], on=TODAY)

    assert findings == [
        end_of_life.Finding(
            product_name="django",
            product_label="Django",
            release_name="3.2",
            eol=datetime.date(2024, 4, 1),
            supported_release_names=["6.0", "5.2"],
            components=["pkg:pypi/django@3.2.25"],
        )
    ]


@pytest.mark.parametrize(
    "component, release_name",
    [
        ("pkg:npm/%40angular/core@12.2.17", "12"),
        ("pkg:npm/@angular/core@12.2.17", "12"),
        ("pkg:maven/org.springframework.boot/spring-boot@2.7.18?type=jar", "2.7"),
        ("pkg:maven/org.springframework.boot/spring-boot@2.7.18-SNAPSHOT#a/b", "2.7"),
        ("pkg:composer/laravel/framework@v8.83.27", "8"),
        ("pkg:maven/org.apache.logging.log4j/log4j-core@2.12.1", "2.12"),
        ("pkg:PyPI/Django@3.2", "3.2"),
        ("pkg:pypi/zope-interface-x@1.0+local", "1"),
        ("pkg:pypi/Zope.Interface_X@1-rc1", "1"),
    ],
)
def testFindEndOfLife_whenPackageUrlVaries_matchesTheRelease(
    end_of_life_data: pathlib.Path, component: str, release_name: str
) -> None:
    """Encoding, qualifiers, case, a v prefix and version suffixes do not prevent the match."""
    findings = end_of_life.find_end_of_life([component], on=TODAY)

    assert [finding.release_name for finding in findings] == [release_name]


@pytest.mark.parametrize(
    "component",
    [
        "pkg:deb/debian/python-django@3.2.25",
        "pkg:rpm/redhat/nginx@1.0",
        "pkg:npm/shared@1.0",
        "pkg:npm/left-pad@1.3.0",
        "pkg:pypi/django",
        "pkg:pypi/django@",
        "pkg:pypi/django@9.9",
        "pkg:pypi/django@1.10.8",
        "pkg:pypi/django@3.20",
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1",
        "",
    ],
)
def testFindEndOfLife_whenComponentIsNotPastEndOfLife_returnsNothing(
    end_of_life_data: pathlib.Path, component: str
) -> None:
    """Distribution, unknown, unversioned and supported components are ignored."""
    assert end_of_life.find_end_of_life([component], on=TODAY) == []


@pytest.mark.parametrize(
    "on, count",
    [(datetime.date(2024, 4, 1), 0), (datetime.date(2024, 4, 2), 1)],
)
def testFindEndOfLife_whenCheckedAroundEndOfLifeDate_reportsOnlyAfterIt(
    end_of_life_data: pathlib.Path, on: datetime.date, count: int
) -> None:
    """A release is supported on its end-of-life date."""
    findings = end_of_life.find_end_of_life(["pkg:pypi/django@3.2.25"], on=on)

    assert len(findings) == count


def testFindEndOfLife_whenReleaseEndedWithoutDate_returnsFindingWithoutDate(
    end_of_life_data: pathlib.Path,
) -> None:
    """An ended release without a date is reported."""
    findings = end_of_life.find_end_of_life(
        ["pkg:maven/org.apache.logging.log4j/log4j-core@1.2.17"], on=TODAY
    )

    assert findings[0].eol is None
    assert findings[0].release_name == "1"
    assert findings[0].supported_release_names == ["2"]


def testFindEndOfLife_whenSeveralComponentsShareARelease_groupsThem(
    end_of_life_data: pathlib.Path,
) -> None:
    """Components of one product release form a single finding."""
    components = [
        "pkg:maven/org.springframework.boot/spring-boot@2.7.18",
        "pkg:maven/org.springframework.boot/spring-boot-starter-web@2.7.1",
    ]

    findings = end_of_life.find_end_of_life(components, on=TODAY)

    assert len(findings) == 1
    assert findings[0].components == components
    assert findings[0].supported_release_names == []


def testFindEndOfLife_whenUsingShippedData_findsOldDjango() -> None:
    """The data file shipped with the agent is readable."""
    findings = end_of_life.find_end_of_life(["pkg:pypi/django@3.2.25"], on=TODAY)

    assert [(finding.product_label, finding.release_name) for finding in findings] == [
        ("Django", "3.2")
    ]
