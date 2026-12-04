import pytest
from pydantic import ValidationError

from supply_chain_analyzer.application.ports.scanning import CliLimits, CliResult
from supply_chain_analyzer.models import (
    PackageVulnerability,
    ScanCoverage,
    ScannerFailure,
    ScanReport,
)


@pytest.fixture
def finding() -> PackageVulnerability:
    return PackageVulnerability(
        vulnerability_id="GHSA-abcd-efgh-ijkl",
        severity="high",
        package_name="@example/widget",
        installed_version="1.2.3",
    )


@pytest.mark.parametrize(
    ("override", "error"),
    [
        ({"expected": 3}, "invalid_coverage_total"),
        ({"failed": -1}, "greater_than_equal"),
        ({"expected": True}, "int_type"),
        ({"unit": "files"}, "literal_error"),
        ({"reason_codes": ()}, "missing_coverage_reason"),
        (
            {"reason_codes": ("unsupported_format", "unsupported_format")},
            "duplicate_coverage_reason",
        ),
        ({"reason_codes": ("scanner said something",)}, "literal_error"),
        ({"reason_codes": ("no_targets",)}, "unexpected_no_targets"),
        ({"skipped": 0, "checked": 2}, "unexpected_coverage_reason"),
    ],
)
def test_coverage_rejects_inconsistent_counts_or_reasons(
    override: dict[str, object], error: str
) -> None:
    data: dict[str, object] = {
        "unit": "lockfile",
        "expected": 2,
        "checked": 1,
        "skipped": 1,
        "failed": 0,
        "reason_codes": ("unsupported_format",),
    }
    with pytest.raises(ValidationError, match=error):
        ScanCoverage.model_validate(data | override)


def test_completed_can_have_no_findings() -> None:
    coverage = ScanCoverage(unit="lockfile", expected=2, checked=2, skipped=0, failed=0)
    report = ScanReport(outcome="completed", coverage=coverage)

    assert report.findings == ()
    assert ScanReport.model_validate_json(report.model_dump_json()) == report
    with pytest.raises(ValidationError, match="missing_partial_coverage"):
        ScanReport(outcome="partial", coverage=coverage)


def test_no_targets_are_skipped() -> None:
    coverage = ScanCoverage(
        unit="lockfile", expected=0, checked=0, skipped=0, failed=0, reason_codes=("no_targets",)
    )
    assert ScanReport(outcome="skipped", coverage=coverage).findings == ()
    with pytest.raises(ValidationError, match="incomplete_coverage"):
        ScanReport(outcome="completed", coverage=coverage)
    with pytest.raises(ValidationError, match="missing_failure_reason"):
        ScanReport(outcome="failed", coverage=coverage)


def test_partial_with_a_checked_unit_can_have_no_findings() -> None:
    coverage = ScanCoverage(
        unit="package",
        expected=3,
        checked=1,
        skipped=1,
        failed=1,
        reason_codes=("unsupported_format", "cli_timeout"),
    )
    assert ScanReport(outcome="partial", coverage=coverage).findings == ()
    with pytest.raises(ValidationError, match="incomplete_coverage"):
        ScanReport(outcome="completed", coverage=coverage)
    with pytest.raises(ValidationError, match="unexpected_results"):
        ScanReport(outcome="failed", coverage=coverage)


def test_partial_requires_evidence_when_no_unit_is_fully_checked(
    finding: PackageVulnerability,
) -> None:
    coverage = ScanCoverage(
        unit="sbom", expected=1, checked=0, skipped=0, failed=1, reason_codes=("unconfirmed_unit",)
    )
    report = ScanReport(outcome="partial", coverage=coverage, findings=(finding,))
    assert ScanReport.model_validate_json(report.model_dump_json()) == report
    assert ScanReport(outcome="failed", coverage=coverage).findings == ()
    with pytest.raises(ValidationError, match="missing_partial_coverage"):
        ScanReport(outcome="partial", coverage=coverage)
    with pytest.raises(ValidationError, match="unexpected_results"):
        ScanReport(outcome="failed", coverage=coverage, findings=(finding,))
    with pytest.raises(ValidationError, match="invalid_skipped_coverage"):
        ScanReport(outcome="skipped", coverage=coverage)


def test_optional_vulnerability_data_is_not_inferred(finding: PackageVulnerability) -> None:
    assert finding.purl is None
    assert finding.ecosystem is None
    assert finding.namespace is None
    assert finding.fixed_versions == ()
    assert finding.lockfile_path is None
    assert finding.layer_digest is None


def test_confirmed_package_coordinates_round_trip() -> None:
    vulnerability = PackageVulnerability(
        vulnerability_id="CVE-2025-1234",
        severity="medium",
        package_name="libwidget",
        installed_version="1:2.0~rc1+dfsg-1",
        purl="pkg:deb/debian/libwidget@1%3A2.0~rc1%2Bdfsg-1?arch=amd64&distro=debian-12",
        ecosystem="deb",
        namespace="debian:12",
        fixed_versions=("1:2.0+dfsg-2",),
        lockfile_path="проект/lock files/dependencies.lock",
        layer_digest="sha256:" + "a" * 64,
    )
    assert (
        PackageVulnerability.model_validate_json(vulnerability.model_dump_json()) == vulnerability
    )


@pytest.mark.parametrize(
    ("field", "invalid"),
    [
        ("vulnerability_id", ""),
        ("vulnerability_id", "a" * 129),
        ("severity", "HIGH"),
        ("package_name", "https://example.invalid/widget"),
        ("package_name", "widget\nsource"),
        ("installed_version", " 1.0"),
        ("installed_version", "a" * 257),
        ("fixed_versions", (">=1.0",)),
        ("fixed_versions", (1,)),
        ("ecosystem", "PyPI"),
        ("namespace", "group\x00name"),
        ("purl", "https://example.invalid/widget"),
        ("purl", "pkg:npm/widget%zz"),
        ("purl", "pkg:npm/widget%0A"),
        ("purl", "pkg:npm/widget?repository_url=https%3A%2F%2Fuser%3Asecret%40example.invalid"),
        ("lockfile_path", ""),
        ("lockfile_path", "/project/uv.lock"),
        ("lockfile_path", "C:/project/uv.lock"),
        ("lockfile_path", "project\\uv.lock"),
        ("lockfile_path", "project/../uv.lock"),
        ("lockfile_path", "./uv.lock"),
        ("lockfile_path", "project//uv.lock"),
        ("lockfile_path", "project\u202e/uv.lock"),
        ("layer_digest", "sha256:abc123"),
        ("layer_digest", "sha256:" + "A" * 64),
    ],
)
def test_vulnerability_rejects_unnormalized_fields(
    finding: PackageVulnerability, field: str, invalid: object
) -> None:
    with pytest.raises(ValidationError, match=field):
        PackageVulnerability.model_validate(finding.model_dump() | {field: invalid})


def test_failure_has_only_stable_data() -> None:
    temporary = ScannerFailure(category="temporary", code="cli_timeout")
    permanent = ScannerFailure(category="permanent", code="invalid_input")

    assert temporary.model_dump() == {"category": "temporary", "code": "cli_timeout"}
    assert permanent.model_dump() == {"category": "permanent", "code": "invalid_input"}


def test_invalid_failure_keeps_raw_values_and_unknown_keys_out_of_repr() -> None:
    marker = "private scanner output"
    for data in ({"code": marker}, {"category": marker}, {marker: marker}, {"stderr": marker}):
        with pytest.raises(ValidationError) as error:
            ScannerFailure.model_validate({"category": "temporary", "code": "cli_timeout"} | data)

        assert marker not in repr(error.value)
        assert marker not in str(error.value)


def test_cli_output_is_visible_only_to_the_normalizer() -> None:
    result = CliResult(exit_code=0, stdout=b"private stdout", stderr=b"private stderr")

    assert result.stdout == b"private stdout"
    assert result.stderr == b"private stderr"
    assert "private" not in repr(result)
    assert result.model_dump() == {"exit_code": 0}
    assert result.model_dump_json() == '{"exit_code":0}'


@pytest.mark.parametrize("timeout", [0.0, -1.0, float("inf"), float("nan")])
def test_cli_timeout_must_be_finite_and_positive(timeout: float) -> None:
    with pytest.raises(ValidationError, match="timeout_seconds"):
        CliLimits(timeout_seconds=timeout, max_stdout_bytes=10, max_stderr_bytes=2)


@pytest.mark.parametrize("limit", ["max_stdout_bytes", "max_stderr_bytes"])
def test_cli_output_limits_must_be_nonnegative(limit: str) -> None:
    data = {"timeout_seconds": 1.0, "max_stdout_bytes": 10, "max_stderr_bytes": 2, limit: -1}
    with pytest.raises(ValidationError, match=limit):
        CliLimits.model_validate(data)
