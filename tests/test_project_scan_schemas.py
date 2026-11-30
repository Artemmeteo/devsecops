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
from agenticsec.project_runs.planning import PlanOmission
from agenticsec.project_runs.results import AnalyzerResult, Coverage
from agenticsec.project_runs.targets import SourceTreeTarget, target_id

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
