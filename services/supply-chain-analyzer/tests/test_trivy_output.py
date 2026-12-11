"""Trivy v0.77.0 JSON projection and per-target normalization tests.

The fixtures retain fields from local `fs` and `image --input` runs with
`--scanners vuln --list-all-pkgs --offline-scan`. The inputs were synthetic
lockfiles and an archive with Debian package metadata. The vulnerability DB
was updated at 2026-12-03T19:06:34Z. Reports were reduced to relevant fields
and selected advisory records.
"""

import json
from pathlib import Path

import pytest

from supply_chain_analyzer.trivy_output import (
    InvalidTrivyReportError,
    TrivyResult,
    normalize_trivy_vulnerabilities,
    parse_trivy_report,
)

_FIXTURES = Path(__file__).parent / "fixtures" / "trivy"


def _last_result(raw: bytes) -> TrivyResult:
    report = parse_trivy_report(raw)
    assert report.results
    return report.results[-1]


def _report_with_result(result: dict[str, object]) -> bytes:
    return json.dumps({"SchemaVersion": 2, "Results": [result]}).encode()


def _vulnerability(**overrides: object) -> dict[str, object]:
    return {
        "VulnerabilityID": "GHSA-abcd-efgh-ijkl",
        "PkgName": "widget",
        "InstalledVersion": "1.2.3",
        "Severity": "MEDIUM",
        **overrides,
    }


def test_real_filesystem_report_preserves_lockfile_and_advisory_identity() -> None:
    result = _last_result((_FIXTURES / "fs.json").read_bytes())
    assert (result.category, result.package_type, result.target) == (
        "lang-pkgs",
        "npm",
        "package-lock.json",
    )
    assert result.packages and result.packages[0].name == "lodash"

    findings = normalize_trivy_vulnerabilities(result, known_lockfiles={"package-lock.json"})
    assert findings
    assert all(item.package_name == "lodash" for item in findings)
    assert all(item.installed_version == "4.17.20" for item in findings)
    assert all(item.lockfile_path == "package-lock.json" for item in findings)
    assert all(item.purl == "pkg:npm/lodash@4.17.20" for item in findings)
    assert all(item.title is None and item.description is None for item in findings)
    assert [(item.vulnerability_id, item.severity, item.fixed_versions) for item in findings] == [
        ("CVE-2020-28500", "medium", ("4.17.21",)),
        ("CVE-2021-23337", "high", ("4.17.21",)),
    ]


def test_real_image_report_preserves_os_and_cve_in_distinct_packages() -> None:
    raw = (_FIXTURES / "image.json").read_bytes()
    report = parse_trivy_report(raw)
    assert report.artifact_type == "container_image"
    assert report.metadata.image_config.os == "linux"
    assert report.metadata.os
    assert (report.metadata.os.family, report.metadata.os.name) == ("debian", "12.5")
    assert report.results
    result = report.results[0]
    assert (result.category, result.package_type) == ("os-pkgs", "debian")
    assert result.packages
    assert {package.name for package in result.packages} == {"libssl3", "openssl"}
    assert all(package.layer.diff_id for package in result.packages)

    findings = normalize_trivy_vulnerabilities(result)
    assert [(item.vulnerability_id, item.package_name) for item in findings] == [
        ("CVE-2025-27587", "libssl3"),
        ("CVE-2025-27587", "openssl"),
    ]
    assert all(item.installed_version == "3.0.11-1~deb12u2" for item in findings)
    assert all(item.fixed_versions == () for item in findings)
    assert all(item.lockfile_path is None and item.layer_digest is None for item in findings)
    assert all(item.title is None and item.description is None for item in findings)


def test_missing_results_empty_results_and_reported_empty_inventory_are_distinct() -> None:
    assert parse_trivy_report(b'{"SchemaVersion":2}').results is None
    assert parse_trivy_report(b'{"SchemaVersion":2,"Results":[]}').results == ()
    empty = _last_result(_report_with_result({"Target": "empty.lock", "Packages": []}))
    assert empty.packages == ()
    assert empty.vulnerabilities == ()
    unknown = _last_result(_report_with_result({"Target": "unknown.lock"}))
    assert unknown.packages is None


def test_real_clean_report_has_inventory_but_no_vulnerabilities() -> None:
    result = _last_result((_FIXTURES / "clean-fs.json").read_bytes())
    assert result.packages and result.packages[0].name == "example-widget"
    assert result.vulnerabilities == ()
    assert normalize_trivy_vulnerabilities(result) == ()


@pytest.mark.parametrize("fix", [{}, {"FixedVersion": ""}])
def test_missing_fix_version_and_unknown_severity_are_preserved(fix: dict[str, str]) -> None:
    raw = _report_with_result(
        {
            "Target": "package-lock.json",
            "Vulnerabilities": [_vulnerability(Severity="UNKNOWN", **fix)],
        }
    )
    (finding,) = normalize_trivy_vulnerabilities(_last_result(raw))
    assert finding.vulnerability_id == "GHSA-abcd-efgh-ijkl"
    assert finding.severity == "unknown"
    assert finding.fixed_versions == ()


def test_duplicate_uses_inventory_identity_and_advisory_source() -> None:
    package = {"Name": "widget", "Version": "1.2.3"}
    source = {"ID": "ghsa"}
    purl = "pkg:npm/widget@1.2.3"
    digest = "sha256:" + "a" * 64
    packages = [
        package
        | {
            "ID": "widget:one",
            "Identifier": {"UID": "one", "PURL": purl},
            "Layer": {"Digest": digest},
        },
        package | {"ID": "widget:two", "Identifier": {"UID": "two"}},
    ]
    vulnerabilities = [
        _vulnerability(PkgIdentifier={"UID": "one"}, DataSource=source, FixedVersion="1.3.0"),
        _vulnerability(
            PkgID="widget:one", DataSource=source, Severity="HIGH", FixedVersion=" 1.4.0, 1.3.0 "
        ),
        _vulnerability(PkgID="widget:two", DataSource=source),
        _vulnerability(PkgID="widget:one", DataSource={"ID": "osv"}, Severity="LOW"),
    ]
    target: dict[str, object] = {
        "Target": "package-lock.json",
        "Packages": packages,
        "Vulnerabilities": vulnerabilities,
    }
    findings = normalize_trivy_vulnerabilities(_last_result(_report_with_result(target)))
    target["Packages"] = packages[::-1]
    target["Vulnerabilities"] = vulnerabilities[::-1]
    assert normalize_trivy_vulnerabilities(_last_result(_report_with_result(target))) == findings
    assert [
        (item.severity, item.purl, item.layer_digest, item.fixed_versions) for item in findings
    ] == [
        ("high", purl, digest, ("1.3.0", "1.4.0")),
        ("medium", None, None, ()),
        ("low", purl, digest, ()),
    ]


@pytest.mark.parametrize("fixture_name", ["fs.json", "image.json"])
@pytest.mark.parametrize(
    ("duplicate_text", "expected_title", "expected_description"),
    [
        ({}, "Advisory title", "First line\nSecond line"),
        (
            {"Title": "Advisory title", "Description": "First line\nSecond line"},
            "Advisory title",
            "First line\nSecond line",
        ),
        ({"Title": "Other title", "Description": "   "}, None, "First line\nSecond line"),
        ({"Title": False, "Description": "Other description"}, "Advisory title", None),
        (
            {"Title": "é" * 161, "Description": "é" * 1201},
            "Advisory title",
            "First line\nSecond line",
        ),
    ],
)
def test_duplicate_advisory_text_is_merged_independently_for_both_trivy_targets(
    fixture_name: str,
    duplicate_text: dict[str, object],
    expected_title: str | None,
    expected_description: str | None,
) -> None:
    document = json.loads((_FIXTURES / fixture_name).read_bytes())
    target = document["Results"][-1]
    original = target["Vulnerabilities"][0]
    duplicate = original | {"Severity": "CRITICAL", "FixedVersion": "9.0.0"}
    target["Vulnerabilities"].append(duplicate)
    known = {"package-lock.json"}
    expected = normalize_trivy_vulnerabilities(
        _last_result(json.dumps(document).encode()), known_lockfiles=known
    )
    original.update(Title="  Advisory title  ", Description="  First line\r\nSecond line  ")
    duplicate.update(duplicate_text)

    findings = normalize_trivy_vulnerabilities(
        _last_result(json.dumps(document).encode()), known_lockfiles=known
    )
    assert len(findings) == len(expected) == 2
    assert [item.model_dump(exclude={"title", "description"}) for item in findings] == [
        item.model_dump() for item in expected
    ]
    (finding,) = [item for item in findings if item.severity == "critical"]
    assert "9.0.0" in finding.fixed_versions
    assert (finding.title, finding.description) == (expected_title, expected_description)
    assert ("title" in finding.model_dump()) == (expected_title is not None)
    assert ("description" in finding.model_dump()) == (expected_description is not None)


def test_ambiguous_inventory_does_not_supply_optional_fields() -> None:
    base = {"Name": "widget", "Version": "1.2.3"}
    raw = _report_with_result(
        {
            "Target": "package-lock.json",
            "Packages": [
                base | {"Identifier": {"UID": "one", "PURL": "pkg:npm/widget@1.2.3"}},
                base | {"Identifier": {"UID": "two"}},
            ],
            "Vulnerabilities": [_vulnerability()],
        }
    )
    (finding,) = normalize_trivy_vulnerabilities(_last_result(raw))
    assert finding.purl is None


@pytest.mark.parametrize(
    "target", ["/private/project/package-lock.json", "../package-lock.json", "other.lock"]
)
def test_target_requires_an_exact_verified_relative_lockfile(target: str) -> None:
    raw = _report_with_result(
        {
            "Target": target,
            "Class": "lang-pkgs",
            "Type": "npm",
            "Vulnerabilities": [_vulnerability()],
        }
    )
    (finding,) = normalize_trivy_vulnerabilities(
        _last_result(raw),
        known_lockfiles={
            "package-lock.json",
            "/private/project/package-lock.json",
            "../package-lock.json",
        },
    )
    assert finding.lockfile_path is None


def test_invalid_advisory_text_and_unlisted_fields_are_discarded() -> None:
    marker = "PRIVATE-TRIVY-OUTPUT"
    raw = _report_with_result(
        {
            "Target": f"/private/{marker}/package-lock.json",
            "Vulnerabilities": [
                _vulnerability(
                    Title=f"{marker}\x00",
                    Description={"text": marker},
                    References=[marker],
                    PkgPath=marker,
                    DataSource={"ID": "ghsa", "URL": marker, "Name": marker},
                    PkgIdentifier={"PURL": "pkg:npm/widget?download_url=" + marker},
                )
            ],
        }
    )
    result = _last_result(raw)
    assert marker in result.target
    assert marker not in repr(result)
    assert marker not in result.model_dump_json()
    (finding,) = normalize_trivy_vulnerabilities(result)
    assert finding.purl is None
    assert marker not in finding.model_dump_json()


@pytest.mark.parametrize(
    "raw",
    [
        b'{"SchemaVersion":2,"Results":PRIVATE-TRIVY-OUTPUT}',
        b'{"SchemaVersion":3}',
        b'{"SchemaVersion":2.0}',
        b'{"SchemaVersion":2,"Trivy":{"Version":"0.76.0"}}',
        b'{"SchemaVersion":2,"Results":[],"Results":[]}',
        b'{"SchemaVersion":2,"Results":null}',
        b'{"SchemaVersion":2,"Results":{}}',
        b'{"SchemaVersion":2,"Metadata":{"OS":null}}',
        b'{"SchemaVersion":2,"Metadata":{"OS":{"Family":"debian","Name":"12","EOSL":NaN}}}',
        b'{"SchemaVersion":2,"Results":[{"Target":"package-lock.json","Packages":null}]}',
        b'{"SchemaVersion":2,"Results":[{"Target":"package-lock.json","Vulnerabilities":null}]}',
        b"\xff",
    ],
)
def test_invalid_report_has_a_stable_error_without_raw_output(raw: bytes) -> None:
    with pytest.raises(InvalidTrivyReportError, match=r"^invalid_report$") as error:
        parse_trivy_report(raw)
    assert error.value.__context__ is None
    assert "PRIVATE-TRIVY-OUTPUT" not in repr(error.value)


@pytest.mark.parametrize("field", ["VulnerabilityID", "PkgName", "InstalledVersion", "Severity"])
def test_incomplete_vulnerability_never_looks_like_a_clean_result(field: str) -> None:
    row = _vulnerability()
    del row[field]
    with pytest.raises(InvalidTrivyReportError, match=r"^invalid_report$"):
        parse_trivy_report(
            _report_with_result({"Target": "package-lock.json", "Vulnerabilities": [row]})
        )


def test_incomplete_inventory_never_confirms_coverage() -> None:
    with pytest.raises(InvalidTrivyReportError, match=r"^invalid_report$"):
        parse_trivy_report(
            _report_with_result({"Target": "package-lock.json", "Packages": [{"Name": "widget"}]})
        )


def test_null_fix_is_invalid_in_trivy_vulnerability() -> None:
    raw = _report_with_result(
        {"Target": "package-lock.json", "Vulnerabilities": [_vulnerability(FixedVersion=None)]}
    )
    with pytest.raises(InvalidTrivyReportError, match=r"^invalid_report$"):
        parse_trivy_report(raw)


def test_invalid_fix_does_not_expose_input_in_normalization_error() -> None:
    marker = "PRIVATE TRIVY OUTPUT"
    raw = _report_with_result(
        {"Target": "package-lock.json", "Vulnerabilities": [_vulnerability(FixedVersion=marker)]}
    )
    with pytest.raises(InvalidTrivyReportError, match=r"^invalid_report$") as error:
        normalize_trivy_vulnerabilities(_last_result(raw))
    assert error.value.__context__ is None
    assert marker not in repr(error.value)
