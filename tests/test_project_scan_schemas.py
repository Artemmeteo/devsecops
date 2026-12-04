import json
from typing import Literal
from uuid import UUID

import pytest
from pydantic import ValidationError

from agenticsec.api.project_schemas import (
    CreateRunRequest,
    ExecutionStatus,
    OciImageSubject,
    ProjectApiError,
    RevisionSubject,
    RunAccepted,
    RunReportResponse,
    RunStatusResponse,
    SnapshotReceipt,
    SnapshotUploadMetadata,
)
from agenticsec.project_inputs.models import OciPlatform
from agenticsec.project_runs.planning import PlanOmission
from agenticsec.project_runs.results import (
    AnalyzerResult,
    Coverage,
    CoverageReason,
    ScannedImage,
    VulnerabilityDetails,
)
from agenticsec.project_runs.targets import OciImageTarget, SourceTreeTarget, target_id

REVISION = "a" * 40
SNAPSHOT_ID = "b" * 64
IMAGE_REF = {"reference": "registry.example/app@sha256:" + "c" * 64}
RUN_ID = UUID(int=1)


@pytest.fixture
def upload_payload() -> dict[str, object]:
    return {
        "repository_id": "example/project",
        "revision": REVISION,
        "archive_sha256": "d" * 64,
        "image": {"image": IMAGE_REF, "platform": {"os": "linux", "architecture": "arm64"}},
        "sboms": [
            {
                "part_name": "sbom-source",
                "media_type": "application/spdx+json",
                "sha256": "e" * 64,
                "subject": {"kind": "revision", "revision": REVISION},
            },
            {
                "part_name": "sbom-image",
                "media_type": "application/vnd.cyclonedx+json",
                "sha256": "f" * 64,
                "subject": {"kind": "oci_image", "image": IMAGE_REF},
            },
        ],
    }


def test_snapshot_upload_preserves_both_sbom_subjects(upload_payload: dict[str, object]) -> None:
    metadata = SnapshotUploadMetadata.model_validate(upload_payload)
    assert metadata.image is not None
    assert metadata.image.platform.architecture == "arm64"
    assert isinstance(metadata.sboms[0].subject, RevisionSubject)
    assert isinstance(metadata.sboms[1].subject, OciImageSubject)
    assert SnapshotUploadMetadata.model_validate_json(metadata.model_dump_json()) == metadata


@pytest.mark.parametrize("revision", [REVISION, "a" * 64])
def test_snapshot_metadata_and_receipt_accept_full_git_revisions(revision: str) -> None:
    metadata = SnapshotUploadMetadata(
        repository_id="example/project", revision=revision, archive_sha256="d" * 64
    )
    assert metadata.image is None and metadata.sboms == []
    receipt = SnapshotReceipt(snapshot_id=SNAPSHOT_ID, revision=metadata.revision)
    assert receipt.model_dump() == {"snapshot_id": SNAPSHOT_ID, "revision": revision}


@pytest.mark.parametrize(
    "revision",
    ["main", "a" * 39, "a" * 41, "a" * 63, "a" * 65, "A" * 40, "g" * 64, REVISION + "\n"],
)
def test_all_revision_fields_reject_invalid_git_shas(revision: str) -> None:
    with pytest.raises(ValidationError, match="revision"):
        SnapshotUploadMetadata(
            repository_id="example/project", revision=revision, archive_sha256="d" * 64
        )
    with pytest.raises(ValidationError, match="revision"):
        SnapshotReceipt(snapshot_id=SNAPSHOT_ID, revision=revision)
    with pytest.raises(ValidationError, match="revision"):
        RevisionSubject(revision=revision)


def test_snapshot_upload_requires_unique_sbom_part_names(upload_payload: dict[str, object]) -> None:
    payload = SnapshotUploadMetadata.model_validate(upload_payload).model_dump()
    payload["sboms"][1]["part_name"] = payload["sboms"][0]["part_name"]
    with pytest.raises(ValidationError, match="duplicate_sbom_part_name"):
        SnapshotUploadMetadata.model_validate(payload)


@pytest.mark.parametrize("reserved", ["archive", "metadata"])
def test_sbom_part_cannot_claim_a_reserved_name(
    upload_payload: dict[str, object], reserved: str
) -> None:
    payload = SnapshotUploadMetadata.model_validate(upload_payload).model_dump()
    payload["sboms"][0]["part_name"] = reserved
    with pytest.raises(ValidationError, match="reserved_sbom_part_name"):
        SnapshotUploadMetadata.model_validate(payload)


def test_oci_subject_requires_a_digest_reference() -> None:
    with pytest.raises(ValidationError, match="invalid_image_reference"):
        OciImageSubject.model_validate({"image": {"reference": "registry.example/app:latest"}})


def test_run_request_requires_an_explicit_profile_version() -> None:
    request = {
        "snapshot_id": SNAPSHOT_ID,
        "profile_id": "standard",
        "ci_run_id": "ci-001",
    }
    with pytest.raises(ValidationError, match="profile_version"):
        CreateRunRequest.model_validate(request)
    dto = CreateRunRequest.model_validate(request | {"profile_version": 2})
    assert CreateRunRequest.model_validate_json(dto.model_dump_json()) == dto


def test_status_tracks_run_and_execution_lifecycle() -> None:
    accepted = RunAccepted(run_id=RUN_ID, status="pending_dispatch")
    assert accepted.model_dump(mode="json") == {
        "run_id": str(RUN_ID),
        "status": "pending_dispatch",
    }
    execution = ExecutionStatus(
        execution_id=UUID(int=2),
        step_key="source",
        analyzer_key="example",
        target_id=target_id(SourceTreeTarget()),
        status="queued",
    )
    status = RunStatusResponse(
        run_id=RUN_ID,
        snapshot_id=SNAPSHOT_ID,
        profile_id="standard",
        profile_version=2,
        status="running",
        executions=(execution,),
    )
    assert RunStatusResponse.model_validate_json(status.model_dump_json()) == status
    with pytest.raises(ValidationError, match="status"):
        RunStatusResponse.model_validate(status.model_dump() | {"status": "partial"})


@pytest.mark.parametrize("outcome", ["completed", "skipped", "partial", "failed"])
def test_report_serializes_analysis_outcomes_independently_of_status(
    outcome: Literal["completed", "skipped", "partial", "failed"],
) -> None:
    target = SourceTreeTarget()
    result = AnalyzerResult(
        result_id=UUID(int=3),
        run_id=RUN_ID,
        execution_id=UUID(int=2),
        attempt_id=UUID(int=4),
        snapshot_id=SNAPSHOT_ID,
        analyzer_key="example",
        target_id=target_id(target),
        target=target,
        outcome=outcome,
        reason_code=None if outcome == "completed" else "test_reason",
        coverage=Coverage(
            unit="file",
            expected=1 if outcome == "completed" else None,
            checked=1 if outcome in {"completed", "partial"} else 0,
            skipped=0,
            failed=0,
        ),
    )
    omission = PlanOmission(
        step_key="image",
        target_kind="oci_image",
        requirement="optional",
        reason_code="image_missing",
    )
    report = RunReportResponse(
        run_id=RUN_ID,
        snapshot_id=SNAPSHOT_ID,
        profile_id="standard",
        profile_version=2,
        outcome=outcome,
        results=(result,),
        omissions=(omission,),
    )
    payload = report.model_dump(mode="json")
    assert payload["outcome"] == outcome
    assert "status" not in payload
    assert payload["results"][0]["outcome"] == outcome
    assert payload["omissions"][0]["reason_code"] == "image_missing"
    assert RunReportResponse.model_validate_json(report.model_dump_json()) == report
    with pytest.raises(ValidationError, match="outcome"):
        RunReportResponse.model_validate(payload | {"outcome": "finished"})


def test_api_error_uses_a_machine_code() -> None:
    assert ProjectApiError(code="report_not_ready").model_dump() == {"code": "report_not_ready"}
    with pytest.raises(ValidationError, match="code"):
        ProjectApiError(code="Report is not ready")


@pytest.fixture
def legacy_result_payload() -> dict[str, object]:
    target = SourceTreeTarget()
    return {
        "schema_version": 1,
        "result_id": str(UUID(int=3)),
        "run_id": str(RUN_ID),
        "execution_id": str(UUID(int=2)),
        "attempt_id": str(UUID(int=4)),
        "snapshot_id": SNAPSHOT_ID,
        "analyzer_key": "example",
        "target_id": target_id(target),
        "target": target.model_dump(mode="json"),
        "outcome": "completed",
        "reason_code": None,
        "findings": [],
        "coverage": {
            "unit": "file",
            "expected": 1,
            "checked": 1,
            "skipped": 0,
            "failed": 0,
            "reason_codes": [],
        },
        "provenance": [],
        "artifacts": [],
    }


def test_legacy_result_round_trips_as_v1(legacy_result_payload: dict[str, object]) -> None:
    result = AnalyzerResult.model_validate_json(json.dumps(legacy_result_payload))
    assert result.coverage_detail is None and result.scanned_image is None
    assert result.coverage.limitations == ()
    assert json.loads(result.model_dump_json()) == legacy_result_payload


@pytest.fixture
def detailed_file_result(legacy_result_payload: dict[str, object]) -> AnalyzerResult:
    return AnalyzerResult.model_validate(
        legacy_result_payload
        | {
            "outcome": "partial",
            "reason_code": "unsupported_lockfile",
            "coverage": Coverage(
                unit="file",
                expected=3,
                checked=2,
                skipped=1,
                failed=0,
                reason_codes=("unsupported_lockfile",),
                limitations=("advisory_metadata_unavailable",),
            ),
            "coverage_detail": {
                "languages": {
                    "javascript": {
                        "expected": 2,
                        "checked": 1,
                        "skipped": 1,
                        "failed": 0,
                        "reasons": {
                            "unsupported_lockfile": {"count": 1, "sample_paths": ["old/yarn.lock"]}
                        },
                    },
                    "python": {
                        "expected": 1,
                        "checked": 1,
                        "skipped": 0,
                        "failed": 0,
                        "reasons": {},
                    },
                },
                "policy_exclusions": {"outside_target": {"count": 2, "sample_paths": ["uv.lock"]}},
            },
            "findings": [
                {
                    "finding_id": str(UUID(int=5)),
                    "rule_id": "TEST-1",
                    "severity": "medium",
                    "location": {"kind": "package", "name": "example", "version": "1.0"},
                    "vulnerability": {
                        "ecosystem": "npm",
                        "fixed_versions": ["1.1"],
                        "lockfile_path": "src/package-lock.json",
                    },
                }
            ],
        }
    )


def test_detailed_file_result_round_trips_as_v1(detailed_file_result: AnalyzerResult) -> None:
    restored = AnalyzerResult.model_validate_json(detailed_file_result.model_dump_json())
    assert restored == detailed_file_result
    assert restored.schema_version == 1 and restored.coverage.expected == 3
    assert restored.coverage_detail is not None
    assert restored.coverage_detail.policy_exclusions["outside_target"].count == 2
    (finding,) = restored.findings
    assert finding.vulnerability is not None
    assert finding.vulnerability.lockfile_path == "src/package-lock.json"


@pytest.mark.parametrize("updates", [{"expected": 4}, {"unit": "component"}, {"reason_codes": ()}])
def test_result_rejects_mismatched_file_coverage_detail(
    detailed_file_result: AnalyzerResult, updates: dict[str, object]
) -> None:
    coverage = Coverage.model_validate(detailed_file_result.coverage.model_dump() | updates)
    with pytest.raises(ValidationError, match="file_coverage_detail_mismatch"):
        AnalyzerResult.model_validate(detailed_file_result.model_dump() | {"coverage": coverage})


@pytest.mark.parametrize(
    ("count", "paths", "error"),
    [
        (1, ("../outside.py",), "invalid_relative_path"),
        (2, ("src/a.py", "src/a.py"), "invalid_coverage_sample"),
        (1, ("src/a.py", "src/b.py"), "invalid_coverage_sample"),
        (6, tuple(f"src/{i}.py" for i in range(6)), "too_long"),
    ],
)
def test_coverage_reason_rejects_invalid_samples(
    count: int, paths: tuple[str, ...], error: str
) -> None:
    with pytest.raises(ValidationError, match=error):
        CoverageReason(count=count, sample_paths=paths)


def test_config_with_full_counts_and_unobservable_suppressions_is_partial(
    legacy_result_payload: dict[str, object],
) -> None:
    coverage = Coverage.model_validate(legacy_result_payload["coverage"])
    completed = AnalyzerResult.model_validate(
        legacy_result_payload
        | {
            "analyzer_key": "config",
            "coverage": coverage.model_dump() | {"limitations": ("other_limitation",)},
        }
    )
    partial = AnalyzerResult.model_validate(
        completed.model_dump()
        | {
            "coverage": coverage.model_dump()
            | {"limitations": ("inline_suppressions_unobservable",)},
            "outcome": "partial",
            "reason_code": "inline_suppressions_unobservable",
        }
    )
    assert completed.findings == partial.findings == ()
    assert partial.coverage.model_dump(exclude={"limitations"}) == coverage.model_dump()
    assert completed.coverage.is_complete and not partial.coverage.is_complete
    assert completed.outcome == "completed" and partial.outcome == "partial"
    assert AnalyzerResult.model_validate_json(partial.model_dump_json()) == partial


@pytest.mark.parametrize(
    ("outcome", "limitations", "reason", "error"),
    [
        (
            "completed",
            ("inline_suppressions_unobservable",),
            None,
            "completed_requires_full_coverage",
        ),
        ("partial", (), "incomplete_scan", "partial_requires_incomplete_coverage"),
        (
            "partial",
            ("other_limitation",),
            "other_limitation",
            "partial_requires_incomplete_coverage",
        ),
        (
            "partial",
            ("inline_suppressions_unobservable",),
            "other_limitation",
            "inline_suppressions_unobservable_reason_required",
        ),
    ],
)
def test_result_rejects_outcome_or_reason_inconsistent_with_config_coverage(
    legacy_result_payload: dict[str, object],
    outcome: str,
    limitations: tuple[str, ...],
    reason: str | None,
    error: str,
) -> None:
    coverage = Coverage.model_validate(legacy_result_payload["coverage"])
    with pytest.raises(ValidationError, match=error):
        AnalyzerResult.model_validate(
            legacy_result_payload
            | {
                "analyzer_key": "config",
                "outcome": outcome,
                "reason_code": reason,
                "coverage": coverage.model_dump() | {"limitations": limitations},
            }
        )


@pytest.fixture
def scanned_image() -> ScannedImage:
    return ScannedImage(
        upstream_manifest_digest="sha256:" + "a" * 64,
        local_manifest_digest="sha256:" + "b" * 64,
        platform=OciPlatform(os="linux", architecture="arm64", variant="v8"),
    )


@pytest.fixture
def image_result_payload(legacy_result_payload: dict[str, object]) -> dict[str, object]:
    target = OciImageTarget.model_validate(
        {"image": IMAGE_REF, "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}}
    )
    return legacy_result_payload | {
        "target": target,
        "target_id": target_id(target),
        "coverage": Coverage(unit="image", expected=1, checked=1, skipped=0, failed=0),
    }


@pytest.mark.parametrize("variant", [None, "v8"])
def test_scanned_image_round_trips_with_independent_digests(
    image_result_payload: dict[str, object], scanned_image: ScannedImage, variant: str | None
) -> None:
    target = OciImageTarget.model_validate(image_result_payload["target"])
    target = OciImageTarget(
        image=target.image, platform=OciPlatform(os="linux", architecture="arm64", variant=variant)
    )
    result = AnalyzerResult.model_validate(
        image_result_payload
        | {"target": target, "target_id": target_id(target), "scanned_image": scanned_image}
    )
    restored = AnalyzerResult.model_validate_json(result.model_dump_json())
    assert restored == result and restored.scanned_image == scanned_image


def test_non_image_target_rejects_scanned_image(
    legacy_result_payload: dict[str, object], scanned_image: ScannedImage
) -> None:
    with pytest.raises(ValidationError, match="scanned_image_requires_oci_target"):
        AnalyzerResult.model_validate(legacy_result_payload | {"scanned_image": scanned_image})


@pytest.mark.parametrize(
    "updates", [{"os": "windows"}, {"architecture": "amd64"}, {"variant": "v9"}]
)
def test_image_target_rejects_mismatched_scanned_platform(
    image_result_payload: dict[str, object], scanned_image: ScannedImage, updates: dict[str, str]
) -> None:
    platform = scanned_image.platform.model_dump() | updates
    with pytest.raises(ValidationError, match="scanned_image_platform_mismatch"):
        AnalyzerResult.model_validate(
            image_result_payload
            | {"scanned_image": scanned_image.model_dump() | {"platform": platform}}
        )


@pytest.mark.parametrize("field", ["upstream_manifest_digest", "local_manifest_digest"])
def test_scanned_image_rejects_invalid_manifest_digest(
    scanned_image: ScannedImage, field: str
) -> None:
    with pytest.raises(ValidationError, match=field):
        ScannedImage.model_validate(scanned_image.model_dump() | {field: "sha512:" + "a" * 128})


@pytest.mark.parametrize(
    ("field", "value"), [("lockfile_path", "../uv.lock"), ("layer_digest", "sha256:1234")]
)
def test_vulnerability_rejects_invalid_location_metadata(field: str, value: str) -> None:
    with pytest.raises(ValidationError, match=field):
        VulnerabilityDetails.model_validate({field: value})


def test_extended_result_rejects_unknown_field(detailed_file_result: AnalyzerResult) -> None:
    with pytest.raises(ValidationError, match="extra_forbidden"):
        AnalyzerResult.model_validate(detailed_file_result.model_dump() | {"extra": True})
