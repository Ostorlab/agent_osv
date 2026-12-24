import datetime
from typing import Any

import pytest
from pytest_mock import plugin

from agent import cve_service_api, end_of_life, osv_output_handler


def testBuildReferences_always_returnReferencesFromTheOsvOutput() -> None:
    """Test that the references are built correctly."""
    references = [
        {"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2018-3721"},
        {
            "type": "WEB",
            "url": "https://github.com/lodash/lodash/commit/d8e069cc3410082e44eb18fcf8e7f3d08ebe1d4a",
        },
        {"type": "WEB", "url": "https://hackerone.com/reports/310443"},
        {
            "type": "ADVISORY",
            "url": "https://github.com/advisories/GHSA-fvqr-27wr-82fm",
        },
        {
            "type": "WEB",
            "url": "https://security.netapp.com/advisory/ntap-20190919-0004/",
        },
        {"type": "WEB", "url": "https://www.npmjs.com/advisories/577"},
    ]

    built_references = osv_output_handler.build_references(references)

    assert built_references == {
        "https://nvd.nist.gov/vuln/detail/CVE-2018-3721": "https://nvd.nist.gov/vuln/detail/CVE-2018-3721",
        "https://github.com/lodash/lodash/commit/d8e069cc3410082e44eb18fcf8e7f3d08ebe1d4a": "https://github.com/lodash/lodash/commit/d8e069cc3410082e44eb18fcf8e7f3d08ebe1d4a",
        "https://hackerone.com/reports/310443": "https://hackerone.com/reports/310443",
        "https://github.com/advisories/GHSA-fvqr-27wr-82fm": "https://github.com/advisories/GHSA-fvqr-27wr-82fm",
        "https://security.netapp.com/advisory/ntap-20190919-0004/": "https://security.netapp.com/advisory/ntap-20190919-0004/",
        "https://www.npmjs.com/advisories/577": "https://www.npmjs.com/advisories/577",
    }


def testPasrseOSVOutput_withValidResponse_returnListOfVulnzData(
    osv_api_output: dict[str, Any],
) -> None:
    """Parse the output of osv api call."""
    cves_data = osv_output_handler.parse_vulnerabilities_osv_api(
        osv_api_output, package_name="lodash", package_version="4.10.0"
    )

    assert len(cves_data) == 1
    assert cves_data[0].risk == "CRITICAL"
    assert cves_data[0].fixed_version == "4.17.21"
    assert (
        """- [CVE-2018-3721](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2018-3721) : Versions of `lodash` before 4.17.5 are vulnerable to prototype pollution. 

The vulnerable functions are 'defaultsDeep', 'merge', and 'mergeWith' which allow a malicious user to modify the prototype of `Object` via `__proto__` causing the addition or modification of an existing property that will exist on all objects.
"""
        in cves_data[0].description
    )


def testParseVulnerabilitiesOsvBinary_withMultipleAdvisories_returnOneVulnData(
    mocker: plugin.MockerFixture,
) -> None:
    """Combine all advisories affecting one package into one vulnerability."""
    cve_data = cve_service_api.CVE(
        risk="HIGH",
        description="CVE description",
        fixed_version=None,
        cvss_v3_vector=None,
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)
    output = {
        "package": {"name": "flatted", "version": "3.3.3"},
        "vulnerabilities": [
            {
                "aliases": ["CVE-2026-32141"],
                "database_specific": {"severity": "MODERATE"},
                "summary": "Moderate advisory",
                "severity": [{"score": "CVSS:3.1/AV:L"}],
                "affected": [{"ranges": [{"events": [{}, {"fixed": "3.4.0"}]}]}],
                "references": [{"type": "WEB", "url": "https://example.com/1"}],
            },
            {
                "aliases": ["CVE-2026-32141", "CVE-2026-33228"],
                "database_specific": {"severity": "HIGH"},
                "summary": "High advisory",
                "severity": [{"score": "CVSS:3.1/AV:N"}],
                "affected": [{"ranges": [{"events": [{}, {"fixed": "3.5.0"}]}]}],
                "references": [{"type": "WEB", "url": "https://example.com/2"}],
            },
        ],
    }

    parsed_vulnerabilities = osv_output_handler.parse_vulnerabilities_osv_binary(
        output,
        file_type="npm",
        file_name="package-lock.json",
    )

    assert len(parsed_vulnerabilities) == 1
    vulnerability = parsed_vulnerabilities[0]
    assert vulnerability.package_name == "flatted"
    assert vulnerability.package_version == "3.3.3"
    assert vulnerability.cves == ["CVE-2026-32141", "CVE-2026-33228"]
    assert vulnerability.risk == "HIGH"
    assert vulnerability.summary == "High advisory"
    assert vulnerability.cvss_v3_vector == "CVSS:3.1/AV:N"
    assert vulnerability.fixed_version == "3.5.0"
    assert vulnerability.references == [
        {"type": "WEB", "url": "https://example.com/1"},
        {"type": "WEB", "url": "https://example.com/2"},
    ]
    assert "CVE-2026-32141" in vulnerability.description
    assert "CVE-2026-33228" in vulnerability.description
    assert vulnerability.description.count("- [CVE-2026-32141]") == 1
    assert "CVE description\n- [CVE-2026-33228]" in vulnerability.description
    assert vulnerability.file_type == "npm"
    assert vulnerability.file_name == "package-lock.json"


def testParseVulnerabilitiesOsvBinary_withCveLessAdvisory_includeItsDetails(
    mocker: plugin.MockerFixture,
) -> None:
    """Explain an advisory when it determines risk but has no CVE alias."""
    cve_data = cve_service_api.CVE(
        risk="LOW",
        description="CVE description",
        fixed_version=None,
        cvss_v3_vector=None,
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)
    output = {
        "package": {"name": "example", "version": "1.0.0"},
        "vulnerabilities": [
            {
                "aliases": ["CVE-2026-10000"],
                "database_specific": {"severity": "LOW"},
                "summary": "Low CVE",
            },
            {
                "id": "GHSA-1111-2222-3333",
                "details": "Advisory without a CVE alias.",
                "database_specific": {"severity": "HIGH"},
                "summary": "High GHSA",
            },
        ],
    }

    vulnerability = osv_output_handler.parse_vulnerabilities_osv_binary(output)[0]

    assert vulnerability.risk == "HIGH"
    assert vulnerability.summary == "High GHSA"
    assert (
        "- GHSA-1111-2222-3333 : Advisory without a CVE alias."
        in vulnerability.description
    )


def testParseVulnerabilitiesOsvBinary_withInvalidFixedVersion_keepValidVersions(
    mocker: plugin.MockerFixture,
) -> None:
    """Ignore unparseable fixes without discarding valid semantic versions."""
    cve_data = cve_service_api.CVE(
        risk="HIGH",
        description="CVE description",
        fixed_version=None,
        cvss_v3_vector=None,
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)
    output = {
        "package": {"name": "example", "version": "1.0.0"},
        "vulnerabilities": [
            {
                "aliases": ["CVE-2026-10000"],
                "database_specific": {"severity": "HIGH"},
                "affected": [{"ranges": [{"events": [{}, {"fixed": "3.5.0"}]}]}],
            },
            {
                "aliases": ["CVE-2026-20000"],
                "database_specific": {"severity": "HIGH"},
                "affected": [{"ranges": [{"events": [{}, {"fixed": "release-4"}]}]}],
            },
        ],
    }

    vulnerability = osv_output_handler.parse_vulnerabilities_osv_binary(output)[0]

    assert vulnerability.fixed_version == "3.5.0"


def testParseVulnerabilitiesOsvBinary_withoutFixedVersions_doesNotLogError(
    mocker: plugin.MockerFixture,
) -> None:
    """Treat the absence of a published fix as a routine condition."""
    cve_data = cve_service_api.CVE(
        risk="HIGH",
        description="CVE description",
        fixed_version=None,
        cvss_v3_vector=None,
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)
    logger_error_mock = mocker.patch("agent.osv_output_handler.logger.error")
    output = {
        "package": {"name": "example", "version": "1.0.0"},
        "vulnerabilities": [
            {
                "aliases": ["CVE-2026-10000"],
                "database_specific": {"severity": "HIGH"},
            }
        ],
    }

    vulnerability = osv_output_handler.parse_vulnerabilities_osv_binary(output)[0]

    assert vulnerability.fixed_version == ""
    logger_error_mock.assert_not_called()


def testParseVulnerabilitiesOsvApi_whenAffectedListsForeignPackages_usesQueriedPackage(
    mocker: plugin.MockerFixture,
) -> None:
    """A record's first affected entry can describe another package (a distro
    build of a bundled framework); only the queried package's endpoints feed
    the recommendation.

    Reproduced from the live OSV no-ecosystem response for opencv: the
    UBUNTU-CVE-2020-11022 record lists ``drupal7`` before ``jquery``, and the
    old first-entry reader fed the drupal7 distro version into jquery's
    aggregate."""
    cve_data = cve_service_api.CVE(
        risk="HIGH",
        description="CVE description",
        fixed_version=None,
        cvss_v3_vector=None,
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)
    output = {
        "vulns": [
            {
                "aliases": ["CVE-2020-11022"],
                "database_specific": {"severity": "HIGH"},
                "affected": [
                    {
                        "package": {
                            "ecosystem": "Ubuntu:Pro:14.04:LTS",
                            "name": "drupal7",
                        },
                        "ranges": [
                            {"events": [{"introduced": "0"}, {"fixed": "7.26-1"}]}
                        ],
                    },
                    {
                        "package": {"ecosystem": "npm", "name": "jquery"},
                        "ranges": [
                            {
                                "type": "SEMVER",
                                "events": [
                                    {"introduced": "1.12.0"},
                                    {"fixed": "3.5.0"},
                                ],
                            }
                        ],
                    },
                ],
            }
        ]
    }

    parsed = osv_output_handler.parse_vulnerabilities_osv_api(
        output, package_name="jquery", package_version="2.2.0"
    )

    assert parsed[0].fixed_version == "3.5.0"


def testParseVulnerabilitiesOsvApi_whenAffectedHasSeveralRanges_collectsCoveringInterval(
    mocker: plugin.MockerFixture,
) -> None:
    """An advisory with two affected intervals names the fix of each branch;
    the recommendation must use the interval covering the detected version.

    Reproduced from GHSA-rmxg-73gg-4p98 (CVE-2015-9251, jquery): the npm
    entry carries [0, 1.12.2) and [1.12.3, 3.0.0). For a detected 2.2.0 only
    the second interval covers; the old first-range reader returned 1.12.2 —
    a version the installed 2.2.0 already exceeds, so the recommendation was
    satisfied by the vulnerable installation itself."""
    cve_data = cve_service_api.CVE(
        risk="HIGH",
        description="CVE description",
        fixed_version=None,
        cvss_v3_vector=None,
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)
    output = {
        "vulns": [
            {
                "aliases": ["CVE-2015-9251"],
                "database_specific": {"severity": "MODERATE"},
                "affected": [
                    {
                        "package": {"ecosystem": "npm", "name": "jquery"},
                        "ranges": [
                            {
                                "type": "SEMVER",
                                "events": [
                                    {"introduced": "0"},
                                    {"fixed": "1.12.2"},
                                    {"introduced": "1.12.3"},
                                    {"fixed": "3.0.0"},
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }

    parsed = osv_output_handler.parse_vulnerabilities_osv_api(
        output, package_name="jquery", package_version="2.2.0"
    )

    assert parsed[0].fixed_version == "3.0.0"


def testParseVulnerabilitiesOsvApi_whenDistroFormatFixedVersionsPresent_keepsSemverAggregate(
    mocker: plugin.MockerFixture,
) -> None:
    """A distro-format fixed version (3.4.6-6.el8, 3.1.1-2+deb9u2) must not
    wipe the recommendation for the whole package.

    The old aggregate was a single max() over semver.Version.parse that
    raised on the first distro string and degraded every CVE's
    recommendation to "latest available version" — the behaviour the live
    opencv query demonstrates."""
    cve_data = cve_service_api.CVE(
        risk="HIGH",
        description="CVE description",
        fixed_version=None,
        cvss_v3_vector=None,
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)
    output = {
        "vulns": [
            {
                "aliases": ["CVE-2026-10001"],
                "database_specific": {"severity": "HIGH"},
                "affected": [
                    {
                        "package": {"ecosystem": "AlmaLinux:8", "name": "opencv"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [
                                    {"introduced": "0"},
                                    {"fixed": "3.4.6-6.el8"},
                                ],
                            }
                        ],
                    }
                ],
            },
            {
                "aliases": ["CVE-2019-10061"],
                "database_specific": {"severity": "CRITICAL"},
                "affected": [
                    {
                        "package": {"ecosystem": "npm", "name": "opencv"},
                        "ranges": [
                            {
                                "type": "SEMVER",
                                "events": [{"introduced": "0"}, {"fixed": "6.1.0"}],
                            }
                        ],
                    }
                ],
            },
        ]
    }

    parsed = osv_output_handler.parse_vulnerabilities_osv_api(
        output, package_name="opencv", package_version="3.4.0"
    )

    assert parsed[0].fixed_version == "6.1.0"


def testParseVulnerabilitiesOsvApi_whenCoveringIntervalClosesWithLastAffected_namesNoFix(
    mocker: plugin.MockerFixture,
) -> None:
    """A covering interval that closes with last_affected names no safe
    version: the recommendation must fall back to the latest available
    version rather than an endpoint that does not cover it."""
    cve_data = cve_service_api.CVE(
        risk="HIGH",
        description="CVE description",
        fixed_version=None,
        cvss_v3_vector=None,
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)
    output = {
        "vulns": [
            {
                "aliases": ["CVE-2020-28500"],
                "database_specific": {"severity": "LOW"},
                "affected": [
                    {
                        "package": {"ecosystem": "npm", "name": "lodash.trimend"},
                        "ranges": [
                            {
                                "type": "SEMVER",
                                "events": [
                                    {"introduced": "0"},
                                    {"last_affected": "4.5.1"},
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }

    parsed = osv_output_handler.parse_vulnerabilities_osv_api(
        output, package_name="lodash.trimend", package_version="4.5.0"
    )

    assert parsed[0].fixed_version == ""


def testParseVulnerabilitiesOsvApi_whenEcosystemGiven_ignoresOtherEcosystemEntries(
    mocker: plugin.MockerFixture,
) -> None:
    """The ecosystem the query was scoped to filters the affected entries:
    the same record's NuGet entry must not feed an npm query."""
    cve_data = cve_service_api.CVE(
        risk="HIGH",
        description="CVE description",
        fixed_version=None,
        cvss_v3_vector=None,
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)
    output = {
        "vulns": [
            {
                "aliases": ["CVE-2015-9251"],
                "database_specific": {"severity": "MODERATE"},
                "affected": [
                    {
                        "package": {"ecosystem": "NuGet", "name": "jQuery"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [{"introduced": "0"}, {"fixed": "1.12.2"}],
                            },
                            {
                                "type": "ECOSYSTEM",
                                "events": [
                                    {"introduced": "1.12.3"},
                                    {"fixed": "3.0.0"},
                                ],
                            },
                        ],
                    },
                    {
                        "package": {"ecosystem": "npm", "name": "jquery"},
                        "ranges": [
                            {
                                "type": "SEMVER",
                                "events": [{"introduced": "0"}, {"fixed": "3.0.0"}],
                            }
                        ],
                    },
                ],
            }
        ]
    }

    parsed = osv_output_handler.parse_vulnerabilities_osv_api(
        output,
        package_name="jquery",
        package_version="2.2.0",
        ecosystems=["npm"],
    )

    assert parsed[0].fixed_version == "3.0.0"


def testParseVulnerabilitiesOsvApi_whenEcosystemIsVersioned_keepsTheFixOfTheQueriedDistroOnly(
    mocker: plugin.MockerFixture,
) -> None:
    """A `Debian` query takes the fix of the `Debian:10` entry and skips the entry of another distribution."""
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )
    record = {
        "id": "DEBIAN-CVE-2023-23916",
        "upstream": ["CVE-2023-23916"],
        "affected": [
            {
                "package": {"name": "curl", "ecosystem": ecosystem},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": fixed}],
                    }
                ],
            }
            for ecosystem, fixed in (
                ("Debian:10", "7.64.0-4+deb10u5"),
                ("Alpine:v3.10", "7.66.0-r0"),
            )
        ],
    }

    parsed = osv_output_handler.parse_vulnerabilities_osv_api(
        output={"vulns": [record]},
        package_name="curl",
        package_version="7.63.0",
        ecosystems=["Debian"],
    )

    assert parsed[0].fixed_version == "7.64.0"


def testWhitelistVulnz_whenMatchIsNotTheFirstAffectedEntry_keepsVuln() -> None:
    """A record whose first affected entry belongs to a non-whitelisted
    ecosystem but that also lists a whitelisted one must be kept: the old
    first-entry check dropped it.

    Reproduced from the live OSV response for a MACHO_LIBRARY-typed jquery
    fingerprint: the Debian entry of a record is rarely the first one."""
    vulnerabilities = [
        {
            "id": "GHSA-6c3j-c64m-qhgq",
            "affected": [
                {
                    "package": {"ecosystem": "npm", "name": "jquery"},
                    "ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.4.0"}]}],
                },
                {
                    "package": {"ecosystem": "Debian:11", "name": "jquery"},
                    "ranges": [
                        {"events": [{"introduced": "0"}, {"fixed": "3.5.1+dfsg-1"}]}
                    ],
                },
            ],
        }
    ]

    whitelisted = osv_output_handler._whitelist_vulnz_from_ecosystems(
        vulnerabilities, ["Debian:11"]
    )

    assert len(whitelisted) == 1


def testGetFixedVersions_whenQueryIsUnscoped_skipsDistributionEntries(
    mocker: plugin.MockerFixture,
) -> None:
    """An unscoped query (no ecosystem, no whitelist) must not collect
    distribution-namespace endpoints: a distro's fixed version is expressed
    in the distribution's own version scheme and is not actionable for an
    upstream consumer.

    The distro strings here both parse as semver (``3.5.1+dfsg-1`` as build
    metadata, ``3.4.6-6.el8`` as a pre-release), which is precisely why
    relying on the semver parse to keep them out is not enough — on the
    previous revision the aggregate emitted ``3.5.1+dfsg-1`` verbatim."""
    affected = [
        {
            "package": {"ecosystem": "Debian:11", "name": "jquery"},
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [
                        {"introduced": "0"},
                        {"fixed": "3.5.1+dfsg-1"},
                    ],
                }
            ],
        },
        {
            "package": {"ecosystem": "AlmaLinux:8", "name": "jquery"},
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "3.4.6-6.el8"}],
                }
            ],
        },
        {
            "package": {"ecosystem": "npm", "name": "jquery"},
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "0"}, {"fixed": "3.4.0"}],
                }
            ],
        },
    ]

    endpoints, _ = osv_output_handler._get_fixed_versions(
        affected, "jquery", package_version="2.2.0"
    )

    assert endpoints == ["3.4.0"]


def testParseVulnerabilitiesOsvApi_whenDistroOnlyRecords_unscopedQuery_degradesGracefully(
    mocker: plugin.MockerFixture,
) -> None:
    """A record set whose matching entries are all distribution namespaces
    yields no recommendation rather than a distro-formatted string.

    With ``3.5.1+dfsg-1`` (which parses as semver build metadata and, on the
    previous revision, was emitted verbatim as the recommendation), the
    unscoped query must skip the distro entries and degrade to the empty
    fixed version — the caller then recommends the latest available
    version. The emitted recommendation never carries a distro-format
    string such as ``3.4.6-6.el8`` or ``3.5.1+dfsg-1``."""
    cve_data = cve_service_api.CVE(
        risk="HIGH",
        description="CVE description",
        fixed_version=None,
        cvss_v3_vector=None,
    )
    mocker.patch("agent.cve_service_api.get_cve_data_from_api", return_value=cve_data)
    output = {
        "vulns": [
            {
                "aliases": ["CVE-2026-10002"],
                "database_specific": {"severity": "HIGH"},
                "affected": [
                    {
                        "package": {"ecosystem": "Debian:11", "name": "somedep"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [
                                    {"introduced": "0"},
                                    {"fixed": "3.5.1+dfsg-1"},
                                ],
                            }
                        ],
                    },
                    {
                        "package": {"ecosystem": "AlmaLinux:8", "name": "somedep"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [
                                    {"introduced": "0"},
                                    {"fixed": "3.4.6-6.el8"},
                                ],
                            }
                        ],
                    },
                ],
            }
        ]
    }

    parsed = osv_output_handler.parse_vulnerabilities_osv_api(
        output, package_name="somedep", package_version="2.2.0"
    )

    assert parsed[0].fixed_version == ""
    for vuln in osv_output_handler.construct_vuln(parsed):
        assert "dfsg" not in vuln.technical_detail
        assert ".el8" not in vuln.technical_detail


def testGetHighestFixedVersion_whenEndpointCarriesDistroSuffix_emitsCanonicalSemver() -> (
    None
):
    """The aggregate emits the parsed version's major.minor.patch, never the
    raw string — the safety net for an endpoint that enters the collection
    through a query scoped to a distribution. ``3.5.1+dfsg-1`` must be recommended as
    ``3.5.1``, not verbatim."""
    assert (
        osv_output_handler._get_highest_fixed_version(
            ["3.5.1+dfsg-1", "3.4.0"], "jquery"
        )
        == "3.5.1"
    )


@pytest.mark.parametrize(
    ("package_name", "installed", "cve", "distribution_fixes"),
    [
        (
            "libssh2",
            "1.11.0",
            "CVE-2025-15661",
            [("Alpine:v3.22", "1.11.1-r3"), ("Alpine:v3.25", "1.11.1-r4")],
        ),
        (
            "libwebp",
            "1.3.0",
            "CVE-2023-4863",
            [("Alpine:v3.17", "1.2.4-r3"), ("Alpine:v3.25", "1.3.1-r1")],
        ),
    ],
)
def testParseVulnerabilitiesOsvApi_whenNativeLibraryFixIsADistributionRevision_recommendsNoVersion(
    mocker: plugin.MockerFixture,
    package_name: str,
    installed: str,
    cve: str,
    distribution_fixes: list[tuple[str, str]],
) -> None:
    """The Alpine revisions patch upstream releases that are still vulnerable: the CVE is reported and no fixed
    version is named."""
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )
    output = {
        "vulns": [
            {
                "id": f"ALPINE-{cve}",
                "upstream": [cve],
                "affected": [
                    {
                        "package": {"name": package_name, "ecosystem": ecosystem},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [{"introduced": "0"}, {"fixed": fixed}],
                            }
                        ],
                    }
                    for ecosystem, fixed in distribution_fixes
                ],
            }
        ]
    }

    parsed = osv_output_handler.parse_vulnerabilities_osv_api(
        output=output,
        package_name=package_name,
        package_version=installed,
        whitelisted_ecosystems=["OSS-Fuzz", "Alpine", "Debian", "Linux", "Bitnami"],
    )

    assert parsed[0].cves == [cve]
    assert parsed[0].fixed_version == ""


@pytest.mark.parametrize(
    "ecosystem",
    [
        "Debian",
        "Debian:11",
        "Alpine",
        "Alpine:v3.19",
        "AlmaLinux:8",
        "Ubuntu:24.04",
        "SUSE:Server:15",
        "openSUSE:Leap:15.5",
        "Root:Alpine:3.18",
        "Red Hat",
        "Photon OS:4.0",
        "Raspberry Pi OS:13",
    ],
)
def testIsDistributionEcosystem_whenDistributionNamespace_returnsTrue(
    ecosystem: str,
) -> None:
    """Bare and release-suffixed distribution namespaces are recognised."""
    assert osv_output_handler._is_distribution_ecosystem(ecosystem) is True


@pytest.mark.parametrize(
    "ecosystem",
    [
        "npm",
        "PyPI",
        "Maven",
        "Go",
        "crates.io",
        "Linux",
        "OSS-Fuzz",
        "Bitnami",
        "SwiftURL",
        "Homebrew",
        "Kubernetes",
        "Echo:PyPI",
        "Android",
        None,
        "",
    ],
)
def testIsDistributionEcosystem_whenPackageManagerOrProjectNamespace_returnsFalse(
    ecosystem: str | None,
) -> None:
    """Package managers, registries and project namespaces are not
    distribution package namespaces and keep contributing to unscoped
    queries."""
    assert osv_output_handler._is_distribution_ecosystem(ecosystem) is False


def testParseVulnerabilitiesOsvApi_whenEcosystemsAreVersioned_keepsDistroRecords(
    mocker: plugin.MockerFixture,
    osvapi_busybox_unscoped: dict[str, Any],
) -> None:
    """Records of `Debian:12` or `Alpine:v3.19` match the `Debian` and `Alpine` whitelist."""
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )

    parsed = osv_output_handler.parse_vulnerabilities_osv_api(
        output=osvapi_busybox_unscoped,
        package_name="busybox",
        package_version="1.30.0",
        whitelisted_ecosystems=["OSS-Fuzz", "Alpine", "Debian", "Linux", "Bitnami"],
    )

    assert len(parsed) == 1
    assert parsed[0].cves == ["CVE-2019-5747"]


def testParseVulnerabilitiesOsvApi_whenEcosystemIsNotWhitelisted_dropsRecords(
    mocker: plugin.MockerFixture,
    osvapi_busybox_unscoped: dict[str, Any],
) -> None:
    """A versioned ecosystem outside the whitelist is still dropped."""
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )
    parsed = osv_output_handler.parse_vulnerabilities_osv_api(
        output=osvapi_busybox_unscoped,
        package_name="busybox",
        package_version="1.30.0",
        whitelisted_ecosystems=["npm"],
    )

    assert parsed[0].cves == []
    assert list(osv_output_handler.construct_vuln(parsed)) == []


def testParseVulnerabilitiesOsvApi_whenCveIsInUpstream_extractsIt(
    mocker: plugin.MockerFixture,
    osvapi_curl_debian10: dict[str, Any],
) -> None:
    """Distro records carry their CVEs in `upstream`, with an empty `aliases`."""
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )

    parsed = osv_output_handler.parse_vulnerabilities_osv_api(
        output=osvapi_curl_debian10,
        package_name="curl",
        package_version="7.64.0",
        ecosystems=["Debian"],
    )

    assert parsed[0].cves == ["CVE-2023-23916"]


def testConstructVuln_whenCveComesFromUpstream_emitsVulnerability(
    mocker: plugin.MockerFixture,
    osvapi_putty_unscoped: dict[str, Any],
) -> None:
    """A record whose CVE is only in `upstream` is no longer skipped."""
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )
    parsed = osv_output_handler.parse_vulnerabilities_osv_api(
        output=osvapi_putty_unscoped,
        package_name="putty",
        package_version="0.80.0",
        whitelisted_ecosystems=["Alpine", "Debian"],
    )

    vulnerabilities = list(osv_output_handler.construct_vuln(parsed))

    assert len(vulnerabilities) == 1
    assert "CVE-2024-31497" in vulnerabilities[0].entry.title


def testParseVulnerabilitiesOsvBinary_whenCveIsInUpstream_extractsIt(
    mocker: plugin.MockerFixture,
) -> None:
    """The binary parser reads `upstream` as well as `aliases`."""
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="LOW", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )
    output = {
        "package": {"name": "example", "version": "1.0.0"},
        "vulnerabilities": [
            {"id": "DEBIAN-CVE-2026-1", "upstream": ["CVE-2026-1"], "aliases": []}
        ],
    }

    vulnerability = osv_output_handler.parse_vulnerabilities_osv_binary(output)[0]

    assert vulnerability.cves == ["CVE-2026-1"]


def testParseVulnerabilitiesOsvBinary_whenUpstreamHasDistroPrefixedIds_keepsOnlyCveIds(
    mocker: plugin.MockerFixture,
) -> None:
    """Identifiers such as `UBUNTU-CVE-...` name a distro record, not a CVE, and are left out."""
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="LOW", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )
    output = {
        "package": {"name": "example", "version": "1.0.0"},
        "vulnerabilities": [
            {
                "id": "UBUNTU-CVE-2026-1",
                "upstream": ["UBUNTU-CVE-2026-1", "CVE-2026-1"],
                "aliases": [],
            }
        ],
    }

    vulnerability = osv_output_handler.parse_vulnerabilities_osv_binary(output)[0]

    assert vulnerability.cves == ["CVE-2026-1"]


def testParseVulnerabilitiesOsvApi_whenRecordsRepeatACve_listsItOnce(
    mocker: plugin.MockerFixture,
) -> None:
    """Several distro records of one upstream CVE produce a single CVE entry."""
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )
    affected = [
        {
            "package": {"name": "curl", "ecosystem": "Debian:10"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
        }
    ]
    output = {
        "vulns": [
            {
                "id": f"{prefix}-CVE-2021-22898",
                "upstream": ["CVE-2021-22898"],
                "details": f"{prefix} advisory",
                "affected": affected,
            }
            for prefix in ("DEBIAN", "UBUNTU", "MAGEIA")
        ]
    }

    parsed = osv_output_handler.parse_vulnerabilities_osv_api(
        output=output,
        package_name="curl",
        package_version="7.64.0",
        whitelisted_ecosystems=["Debian"],
    )

    assert parsed[0].cves == ["CVE-2021-22898"]
    assert parsed[0].description == (
        "- [CVE-2021-22898](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-22898) : "
        "DEBIAN advisory\n"
    )


@pytest.mark.parametrize(
    "installed,fixed_versions,expected",
    [
        ("8.14.1-r1", ["8.14.1-r2"], "8.14.1-r2"),
        ("8.14.1-r1", ["8.14.1-r10", "8.14.1-r9"], "8.14.1-r10"),
        ("8.14.1-r10", ["8.14.1-r9"], ""),
        ("2.42_rc1-r0", ["2.42-r1", "2.42_alpha2-r0"], "2.42-r1"),
    ],
)
def testParseVulnerabilitiesOsvApi_whenAlpinePackage_recommendsTheApkRevision(
    mocker: plugin.MockerFixture,
    installed: str,
    fixed_versions: list[str],
    expected: str,
) -> None:
    """Alpine fixed versions keep their revision and follow apk ordering."""
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )
    output = {
        "vulns": [
            {
                "id": f"ALPINE-CVE-2025-{index}",
                "upstream": [f"CVE-2025-{index}"],
                "affected": [
                    {
                        "package": {"name": "curl", "ecosystem": "Alpine:v3.20"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [{"introduced": "0"}, {"fixed": fixed}],
                            }
                        ],
                    }
                ],
            }
            for index, fixed in enumerate(fixed_versions)
        ]
    }

    parsed = osv_output_handler.parse_vulnerabilities_osv_api(
        output=output,
        package_name="curl",
        package_version=installed,
        whitelisted_ecosystems=["Alpine"],
    )

    assert parsed[0].fixed_version == expected


def testParseVulnerabilitiesOsvApi_whenRecordsLackDetails_keepsTheAvailableText(
    mocker: plugin.MockerFixture,
) -> None:
    """A record without details neither prints `None` nor hides the text of another record of its CVE."""
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )
    output = {
        "vulns": [
            {"id": "DLA-1", "upstream": ["CVE-2026-1"]},
            {"id": "DEBIAN-CVE-2026-1", "upstream": ["CVE-2026-1"], "details": "Text"},
            {"id": "DLA-2", "upstream": ["CVE-2026-2"]},
            {},
        ]
    }

    parsed = osv_output_handler.parse_vulnerabilities_osv_api(
        output=output, package_name="curl", package_version="7.64.0"
    )

    assert parsed[0].description == (
        "- [CVE-2026-1](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-1) : Text\n"
        "- [CVE-2026-2](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-2) : \n"
    )


@pytest.mark.parametrize(("ecosystem", "expected"), [("PyPI", ["4.0.2"]), ("npm", [])])
def testGetFixedVersions_whenEntrySpellsTheNameDifferently_matchesItOnPyPIOnly(
    ecosystem: str, expected: list[str]
) -> None:
    """PyPI treats `Flask_Cors` and `flask-cors` as one distribution, other ecosystems as two packages."""
    affected = [
        {
            "package": {"ecosystem": ecosystem, "name": "Flask_Cors"},
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "4.0.2"}],
                }
            ],
        }
    ]

    endpoints, _ = osv_output_handler._get_fixed_versions(
        affected, "flask-cors", package_version="3.0.0", ecosystems=[ecosystem]
    )

    assert endpoints == expected


@pytest.mark.parametrize(
    ("package_name", "installed", "intervals", "expected"),
    [
        ("pyyaml", "5.3.1", [("0", "5.4")], "5.4"),
        ("django", "4.2", [("0", "4.2.1"), ("5.0", "5.0.1")], "4.2.1"),
    ],
)
def testParseVulnerabilitiesOsvApi_whenPyPIVersionsAreNotSemver_recommendsTheFixOfTheInstalledBranch(
    mocker: plugin.MockerFixture,
    package_name: str,
    installed: str,
    intervals: list[tuple[str, str]],
    expected: str,
) -> None:
    """Python package versions with two components are compared in the PyPI order."""
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )
    output = {
        "vulns": [
            {
                "id": "GHSA-1",
                "aliases": ["CVE-2026-1"],
                "affected": [
                    {
                        "package": {"name": package_name, "ecosystem": "PyPI"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [
                                    {"introduced": introduced},
                                    {"fixed": fixed},
                                ],
                            }
                            for introduced, fixed in intervals
                        ],
                    }
                ],
            }
        ]
    }

    parsed = osv_output_handler.parse_vulnerabilities_osv_api(
        output=output,
        package_name=package_name,
        package_version=installed,
        ecosystems=["PyPI"],
    )

    assert parsed[0].fixed_version == expected


NATIVE_LIBRARY_ECOSYSTEMS = ["OSS-Fuzz", "Alpine", "Debian", "Linux", "Bitnami"]


def _build_distribution_record(
    cve: str,
    package_name: str,
    fixes: dict[str, str | None],
    severity: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """An OSV record of a CVE with the fixed version of each distribution release, None when it has none."""
    affected = []
    for ecosystem, fixed in fixes.items():
        events = [{"introduced": "0"}]
        if fixed is not None:
            events.append({"fixed": fixed})
        affected.append(
            {
                "package": {"name": package_name, "ecosystem": ecosystem},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }
        )
    return {
        "id": f"DEBIAN-{cve}",
        "upstream": [cve],
        "affected": affected,
        "severity": severity or [],
    }


@pytest.mark.parametrize(
    "package_name,installed,fixes,expected",
    [
        ("zlib", "1.3.2", {"Debian:12": "1:1.1.4-10", "Debian:14": "1:1.1.4-10"}, []),
        ("zlib", "1.3.2", {"Debian:14": "1:1.3.dfsg+really1.3.1-1+deb13u1"}, []),
        ("zlib", "1.3.2", {"Debian:12": None, "Debian:13": "1:1.3.dfsg-2"}, []),
        ("openssl", "1.1.1w", {"Debian:11": "1.1.1n-0+deb11u5"}, []),
        ("zlib", "1.3.2", {"Debian:14": "1:1.3.dfsg+really1.3.2-4"}, ["CVE-2026-1"]),
        ("zlib", "1.3.0", {"Debian:14": "1:1.3.dfsg-2"}, ["CVE-2026-1"]),
        (
            "zlib",
            "1.2.13",
            {"Debian:12": "1:1.2.11.dfsg-4", "Debian:14": "1:1.3.dfsg-2"},
            ["CVE-2026-1"],
        ),
        (
            "ffmpeg",
            "8.0.1",
            {"Debian:12": "7:5.1.6-0+deb12u1", "Debian:14": None},
            ["CVE-2026-1"],
        ),
        ("ffmpeg", "8.0.1", {"Debian:14": None}, ["CVE-2026-1"]),
        ("libssh2", "1.11.1", {"Alpine:v3.22": "1.11.1-r4"}, ["CVE-2026-1"]),
        ("zlib", "1.3.2", {"Bitnami": "1.2.0"}, ["CVE-2026-1"]),
    ],
    ids=[
        "epoch",
        "really_suffix",
        "old_release_left_unpatched",
        "patch_letter",
        "same_upstream_release",
        "trailing_zero",
        "newer_release_fixed_later",
        "newest_release_unpatched",
        "no_fix",
        "alpine_patch_of_the_same_release",
        "not_a_distribution",
    ],
)
def testParseVulnerabilitiesOsvApi_whenDistributionFixIsOlderThanTheLibrary_dropsTheRecord(
    mocker: plugin.MockerFixture,
    package_name: str,
    installed: str,
    fixes: dict[str, str | None],
    expected: list[str],
) -> None:
    """A record is dropped only when the library is a later upstream release than the distribution fix."""
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )

    parsed = osv_output_handler.parse_vulnerabilities_osv_api(
        output={
            "vulns": [_build_distribution_record("CVE-2026-1", package_name, fixes)]
        },
        package_name=package_name,
        package_version=installed,
        whitelisted_ecosystems=NATIVE_LIBRARY_ECOSYSTEMS,
    )

    assert parsed[0].cves == expected


@pytest.mark.parametrize(
    "severity,expected",
    [
        (
            [
                {
                    "type": "CVSS_V3",
                    "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                }
            ],
            "CRITICAL",
        ),
        (
            [
                {
                    "type": "CVSS_V4",
                    "score": "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
                },
                {
                    "type": "CVSS_V3",
                    "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                },
            ],
            "HIGH",
        ),
        (
            [
                {
                    "type": "CVSS_V4",
                    "score": "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
                }
            ],
            "MEDIUM",
        ),
        (
            [
                {
                    "type": "CVSS_V3",
                    "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                }
            ],
            "POTENTIALLY",
        ),
    ],
    ids=["v3", "v3_before_v4", "v4_only", "no_impact"],
)
def testParseVulnerabilitiesOsvApi_whenRecordHasACvssVector_ratesItWithoutTheNvd(
    mocker: plugin.MockerFixture, severity: list[dict[str, str]], expected: str
) -> None:
    """The CVSS vector of a distribution record gives its risk, and also rates the other records of the CVE."""
    lookup = mocker.patch("agent.cve_service_api.get_cve_data_from_api")
    output = {
        "vulns": [
            _build_distribution_record("CVE-2026-1", "zlib", {"Debian:13": None}),
            _build_distribution_record(
                "CVE-2026-1", "zlib", {"Alpine:v3.24": "1.4-r0"}, severity
            ),
        ]
    }

    parsed = osv_output_handler.parse_vulnerabilities_osv_api(
        output=output,
        package_name="zlib",
        package_version="1.3.2",
        whitelisted_ecosystems=NATIVE_LIBRARY_ECOSYSTEMS,
    )

    assert parsed[0].risk == expected
    assert lookup.call_count == 0


def testParseVulnerabilitiesOsvApi_whenCvssVectorIsInvalid_asksTheNvd(
    mocker: plugin.MockerFixture,
) -> None:
    """A vector that cannot be read counts as no severity."""
    mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="HIGH", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )
    severity = [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N"}]

    parsed = osv_output_handler.parse_vulnerabilities_osv_api(
        output={
            "vulns": [
                _build_distribution_record(
                    "CVE-2026-1", "zlib", {"Alpine:v3.24": "1.4-r0"}, severity
                )
            ]
        },
        package_name="zlib",
        package_version="1.3.2",
        whitelisted_ecosystems=NATIVE_LIBRARY_ECOSYSTEMS,
    )

    assert parsed[0].risk == "HIGH"


def testParseVulnerabilitiesOsvApi_whenManyCvesHaveNoSeverity_capsTheNvdLookups(
    mocker: plugin.MockerFixture,
) -> None:
    """A library with many unrated CVEs reports them all with a bounded number of NVD calls."""
    lookup = mocker.patch(
        "agent.cve_service_api.get_cve_data_from_api",
        return_value=cve_service_api.CVE(
            risk="MEDIUM", description="", fixed_version=None, cvss_v3_vector=None
        ),
    )
    records = [
        _build_distribution_record(f"CVE-2026-{index}", "ffmpeg", {"Debian:14": None})
        for index in range(100)
    ]

    parsed = osv_output_handler.parse_vulnerabilities_osv_api(
        output={"vulns": records},
        package_name="ffmpeg",
        package_version="8.0.1",
        whitelisted_ecosystems=NATIVE_LIBRARY_ECOSYSTEMS,
    )

    assert len(parsed[0].cves) == 100
    assert parsed[0].risk == "MEDIUM"
    assert lookup.call_count == osv_output_handler.MAX_NVD_LOOKUPS_PER_LIBRARY


def testBuildEndOfLifeVuln_whenReleaseHasNoEndOfLifeDate_reportsDateAsNotPublished() -> (
    None
):
    """A release that ended without a date is described without one."""
    finding = end_of_life.Finding(
        product_name="log4j",
        product_label="Apache Log4j",
        release_name="1",
        eol=None,
        supported_release_names=["2"],
        components=["pkg:maven/log4j/log4j@1.2.17"],
    )

    vulnz = list(osv_output_handler.build_end_of_life_vuln([finding]))

    assert vulnz[0].entry.title == "End-of-life software: Apache Log4j 1"
    assert vulnz[0].entry.description == "Apache Log4j 1 has reached end of life."
    assert "- **End of life**: `not published`" in vulnz[0].technical_detail


def testBuildEndOfLifeVuln_whenComponentsExceedShownLimit_countsTheHiddenOnes() -> None:
    """Only the first components are listed, followed by the count of the others."""
    components = [
        f"pkg:maven/org.springframework.boot/starter-{index}@2.7.18"
        for index in range(osv_output_handler.MAX_SHOWN_COMPONENTS + 3)
    ]
    finding = end_of_life.Finding(
        product_name="spring-boot",
        product_label="Spring Boot",
        release_name="2.7",
        eol=datetime.date(2023, 11, 24),
        supported_release_names=[],
        components=components,
    )

    vulnz = list(osv_output_handler.build_end_of_life_vuln([finding]))

    technical_detail = vulnz[0].technical_detail
    assert (
        f"`{components[osv_output_handler.MAX_SHOWN_COMPONENTS - 1]}`"
        in technical_detail
    )
    assert (
        f"`{components[osv_output_handler.MAX_SHOWN_COMPONENTS]}`"
        not in technical_detail
    )
    assert technical_detail.endswith("  - and 3 more\n") is True
