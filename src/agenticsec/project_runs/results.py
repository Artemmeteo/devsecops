from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import AfterValidator, Field, field_validator, model_validator

from agenticsec.project_inputs.models import Digest, relative_path

from .jobs import AnalyzerJob
from .models import AnalyzerKey, ErrorCode, RunModel
from .targets import AnalyzerTarget, target_id

_LineNumber = Annotated[int, Field(ge=1, strict=True)]
_Count = Annotated[int, Field(ge=0, strict=True)]


class FileLocation(RunModel):
    kind: Literal["file"] = "file"
    path: Annotated[str, AfterValidator(relative_path)]
    start_line: _LineNumber | None = None
    end_line: _LineNumber | None = None

    @model_validator(mode="after")
    def check_line_order(self) -> Self:
        if self.start_line is not None and self.end_line is not None:
            if self.end_line < self.start_line:
                raise ValueError("invalid_line_range")
        return self


class PackageLocation(RunModel):
    kind: Literal["package"] = "package"
    name: str = Field(min_length=1)
    version: str = Field(min_length=1)
    purl: Annotated[str, Field(pattern=r"^pkg:[a-zA-Z][a-zA-Z0-9.+-]*/\S+$")] | None = None


class ImageLocation(RunModel):
    kind: Literal["image"] = "image"
    layer_digest: Digest | None = None


class Finding(RunModel):
    finding_id: UUID
    rule_id: str = Field(min_length=1, pattern=r"^\S+$")
    severity: Literal["unknown", "info", "low", "medium", "high", "critical"]
    location: Annotated[FileLocation | PackageLocation | ImageLocation, Field(discriminator="kind")]


class Coverage(RunModel):
    unit: Literal["file", "component", "image"]
    expected: _Count | None
    checked: _Count
    skipped: _Count
    failed: _Count
    reason_codes: tuple[ErrorCode, ...] = ()

    @model_validator(mode="after")
    def check_total(self) -> Self:
        if self.expected is not None and self.checked + self.skipped + self.failed > self.expected:
            raise ValueError("coverage_exceeds_expected")
        return self

    @property
    def is_complete(self) -> bool:
        return self.expected == self.checked and self.skipped == 0 and self.failed == 0


class ComponentVersion(RunModel):
    kind: Literal["tool", "rules", "database", "model"]
    name: str = Field(min_length=1)
    version: str | None = Field(default=None, min_length=1)
    sha256: Digest | None = None


class ReportArtifactRef(RunModel):
    artifact_id: UUID
    artifact_type: str = Field(min_length=1)
    media_type: str = Field(min_length=1)
    sha256: Digest


class AnalyzerResult(RunModel):
    schema_version: Literal[1] = 1
    result_id: UUID
    run_id: UUID
    execution_id: UUID
    attempt_id: UUID
    snapshot_id: Digest
    analyzer_key: AnalyzerKey
    target_id: Digest
    target: AnalyzerTarget
    outcome: Literal["completed", "skipped", "partial", "failed"]
    reason_code: ErrorCode | None = None
    findings: tuple[Finding, ...] = ()
    coverage: Coverage
    provenance: tuple[ComponentVersion, ...] = ()
    artifacts: tuple[ReportArtifactRef, ...] = ()

    @field_validator("schema_version", mode="before")
    @classmethod
    def check_schema_version_type(cls, value: object) -> int:
        if type(value) is not int:
            raise ValueError("invalid_schema_version")
        return value

    @model_validator(mode="after")
    def check_result(self) -> Self:
        if self.target_id != target_id(self.target):
            raise ValueError("target_id_mismatch")
        if self.outcome != "completed" and self.reason_code is None:
            raise ValueError("missing_reason_code")
        if self.outcome == "completed" and not self.coverage.is_complete:
            raise ValueError("completed_requires_full_coverage")
        if self.outcome == "partial" and self.coverage.is_complete:
            raise ValueError("partial_requires_incomplete_coverage")
        if self.outcome == "skipped" and self.coverage.checked != 0:
            raise ValueError("skipped_with_checked_units")
        if self.outcome in {"skipped", "failed"} and self.findings:
            raise ValueError("unexpected_findings")
        return self


def failed_result(
    job: AnalyzerJob, attempt_id: UUID, result_id: UUID, reason: ErrorCode
) -> AnalyzerResult:
    units: dict[str, Literal["file", "component", "image"]] = {
        "source_tree": "file",
        "sbom": "component",
        "oci_image": "image",
    }
    return AnalyzerResult(
        result_id=result_id,
        attempt_id=attempt_id,
        execution_id=job.execution_id,
        run_id=job.run_id,
        snapshot_id=job.snapshot_id,
        analyzer_key=job.analyzer_key,
        target=job.target,
        target_id=job.target_id,
        outcome="failed",
        reason_code=reason,
        coverage=Coverage(
            unit=units[job.target.kind],
            expected=None,
            checked=0,
            skipped=0,
            failed=0,
            reason_codes=(reason,),
        ),
    )


def matches_job(
    result: AnalyzerResult, job: AnalyzerJob, attempt_id: UUID, result_id: UUID
) -> bool:
    return (
        result.execution_id == job.execution_id
        and result.run_id == job.run_id
        and result.snapshot_id == job.snapshot_id
        and result.analyzer_key == job.analyzer_key
        and result.target_id == job.target_id
        and result.target == job.target
        and result.attempt_id == attempt_id
        and result.result_id == result_id
    )
