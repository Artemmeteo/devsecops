from uuid import UUID

import pytest
from pydantic import ValidationError

from agenticsec.project_runs.results import (
    AnalyzerResult,
    ComponentVersion,
    Coverage,
    FileLocation,
    Finding,
    ImageLocation,
    PackageLocation,
    ReportArtifactRef,
)
from agenticsec.project_runs.targets import SourceTreeTarget, target_id


@pytest.fixture
def result_fields() -> dict[str, object]:
    target = SourceTreeTarget(root="src")
    return {
        "result_id": UUID(int=1),
        "run_id": UUID(int=2),
        "execution_id": UUID(int=3),
        "attempt_id": UUID(int=4),
        "snapshot_id": "a" * 64,
        "analyzer_key": "example.scanner",
        "target": target,
        "target_id": target_id(target),
    }


def file_coverage(
    expected: int | None, checked: int, skipped: int = 0, failed: int = 0
) -> Coverage:
    return Coverage(unit="file", expected=expected, checked=checked, skipped=skipped, failed=failed)


@pytest.mark.parametrize(
    ("outcome", "reason", "coverage"),
    [
        ("completed", None, file_coverage(0, 0)),
        ("completed", None, file_coverage(2, 2)),
        ("skipped", "unsupported", file_coverage(3, 0, skipped=3)),
        ("partial", "timeout", file_coverage(None, 0)),
        ("partial", "timeout", file_coverage(4, 2)),
        ("failed", "backend_error", file_coverage(2, 1, failed=1)),
    ],
)
def test_empty_results_round_trip_for_each_outcome(
    result_fields: dict[str, object], outcome: str, reason: str | None, coverage: Coverage
) -> None:
    result = AnalyzerResult.model_validate(
        result_fields | {"outcome": outcome, "reason_code": reason, "coverage": coverage}
    )
    assert not result.findings
    assert AnalyzerResult.model_validate_json(result.model_dump_json()) == result


@pytest.mark.parametrize(
    "location",
    [
        FileLocation(path="src/app.py", start_line=3, end_line=3),
        PackageLocation(name="example", version="2.0", purl="pkg:pypi/example@2.0"),
        ImageLocation(layer_digest="b" * 64),
    ],
)
@pytest.mark.parametrize(
    ("outcome", "reason", "coverage"),
    [
        ("completed", None, file_coverage(1, 1)),
        ("partial", "interrupted", file_coverage(None, 1)),
        ("partial", "interrupted", file_coverage(2, 1, failed=1)),
    ],
)
def test_results_preserve_typed_findings_provenance_and_artifacts(
    result_fields: dict[str, object],
    location: FileLocation | PackageLocation | ImageLocation,
    outcome: str,
    reason: str | None,
    coverage: Coverage,
) -> None:
    finding = Finding(
        finding_id=UUID(int=5), rule_id="CVE-2024-12345", severity="high", location=location
    )
    tool = ComponentVersion(kind="tool", name="example", version="2.1", sha256="c" * 64)
    database = ComponentVersion(kind="database", name="advisories")
    report = ReportArtifactRef(
        artifact_id=UUID(int=6),
        artifact_type="report",
        media_type="application/json",
        sha256="d" * 64,
    )
    result = AnalyzerResult.model_validate(
        result_fields
        | {
            "outcome": outcome,
            "reason_code": reason,
            "coverage": coverage,
            "findings": [finding],
            "provenance": [tool, database],
            "artifacts": [report],
        }
    )
    restored = AnalyzerResult.model_validate_json(result.model_dump_json())
    assert restored == result
    assert restored.findings[0].location == location
    assert restored.provenance[1].version is None and restored.provenance[1].sha256 is None


@pytest.mark.parametrize(
    ("outcome", "coverage", "error"),
    [
        ("completed", file_coverage(None, 4), "completed_requires_full_coverage"),
        ("completed", file_coverage(2, 1), "completed_requires_full_coverage"),
        ("completed", file_coverage(2, 1, skipped=1), "completed_requires_full_coverage"),
        ("completed", file_coverage(2, 1, failed=1), "completed_requires_full_coverage"),
        ("skipped", file_coverage(None, 1), "skipped_with_checked_units"),
        ("partial", file_coverage(2, 2), "partial_requires_incomplete_coverage"),
        ("partial", file_coverage(0, 0), "partial_requires_incomplete_coverage"),
    ],
)
def test_outcome_rejects_contradictory_coverage(
    result_fields: dict[str, object], outcome: str, coverage: Coverage, error: str
) -> None:
    with pytest.raises(ValidationError, match=error):
        AnalyzerResult.model_validate(
            result_fields
            | {
                "outcome": outcome,
                "reason_code": "interrupted",
                "coverage": coverage,
            }
        )


@pytest.mark.parametrize("outcome", ["skipped", "partial", "failed"])
def test_incomplete_results_require_a_reason(
    result_fields: dict[str, object], outcome: str
) -> None:
    with pytest.raises(ValidationError, match="missing_reason_code"):
        AnalyzerResult.model_validate(
            result_fields
            | {
                "outcome": outcome,
                "coverage": file_coverage(None, 0),
            }
        )


@pytest.mark.parametrize("outcome", ["skipped", "failed"])
def test_skipped_and_failed_results_reject_findings(
    result_fields: dict[str, object], outcome: str
) -> None:
    finding = Finding(
        finding_id=UUID(int=5),
        rule_id="rule1",
        severity="low",
        location=FileLocation(path="src/app.py"),
    )
    with pytest.raises(ValidationError, match="unexpected_findings"):
        AnalyzerResult.model_validate(
            result_fields
            | {
                "outcome": outcome,
                "coverage": file_coverage(None, 0),
                "reason_code": "timeout",
                "findings": [finding],
            }
        )


@pytest.mark.parametrize("counter", ["expected", "checked", "skipped", "failed"])
@pytest.mark.parametrize("value", [-1, 0.5, True])
def test_coverage_requires_nonnegative_integers(counter: str, value: int | float) -> None:
    payload = file_coverage(None, 0).model_dump() | {counter: value}
    with pytest.raises(ValidationError) as error:
        Coverage.model_validate(payload)
    assert error.value.errors()[0]["loc"] == (counter,)


def test_coverage_bounds_the_sum_only_for_known_inventory() -> None:
    coverage = file_coverage(None, 1, skipped=1, failed=1)
    with pytest.raises(ValidationError, match="coverage_exceeds_expected"):
        Coverage.model_validate(coverage.model_dump() | {"expected": 2})


def test_result_rejects_id_of_another_target(result_fields: dict[str, object]) -> None:
    with pytest.raises(ValidationError, match="target_id_mismatch"):
        AnalyzerResult.model_validate(
            result_fields
            | {
                "target_id": target_id(SourceTreeTarget()),
                "outcome": "completed",
                "coverage": file_coverage(1, 1),
            }
        )


@pytest.mark.parametrize(
    "fields", [{"path": "../app"}, {"start_line": 0}, {"start_line": 3, "end_line": 2}]
)
def test_file_location_rejects_invalid_coordinates(fields: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        FileLocation.model_validate({"path": "src/app.py"} | fields)


@pytest.mark.parametrize("field", ["snippet", "secret_value"])
def test_finding_rejects_raw_evidence_fields(field: str) -> None:
    with pytest.raises(ValidationError) as error:
        Finding.model_validate(
            {
                "finding_id": UUID(int=5),
                "rule_id": "rule1",
                "severity": "info",
                "location": {"kind": "file", "path": "src/app.py"},
                field: "synthetic-private",
            }
        )
    assert error.value.errors()[0]["type"] == "extra_forbidden"
    assert "synthetic-private" not in str(error.value)
