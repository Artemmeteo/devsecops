from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import AfterValidator, Field, field_validator, model_validator

from agenticsec.project_inputs.models import Digest, relative_path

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
