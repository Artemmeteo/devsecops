from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import Field, model_validator

from agenticsec.project_inputs.models import (
    Digest,
    GitRevision,
    OciImageRef,
    OciPlatform,
    SbomMediaType,
    SbomSubject,
)
from agenticsec.project_inputs.models import (
    OciImageSubject as OciImageSubject,
)
from agenticsec.project_inputs.models import (
    RevisionSubject as RevisionSubject,
)
from agenticsec.project_runs.models import AnalyzerKey, ErrorCode
from agenticsec.project_runs.planning import PlanOmission
from agenticsec.project_runs.results import AnalyzerResult, FileCoverageDetail
from agenticsec.schemas import ApiModel

type RunStatus = Literal["pending_dispatch", "queued", "running", "finished"]
type RunOutcome = Literal["completed", "skipped", "partial", "failed"]

_ProfileVersion = Annotated[int, Field(ge=1, strict=True)]


class ImageUploadMetadata(ApiModel):
    image: OciImageRef
    platform: OciPlatform


class SbomUploadMetadata(ApiModel):
    part_name: str = Field(min_length=1)
    media_type: SbomMediaType
    sha256: Digest
    subject: SbomSubject


class SnapshotUploadMetadata(ApiModel):
    repository_id: str = Field(min_length=1)
    revision: GitRevision
    archive_sha256: Digest
    image: ImageUploadMetadata | None = None
    sboms: list[SbomUploadMetadata] = Field(default_factory=list)

    @model_validator(mode="after")
    def check_sbom_part_names(self) -> Self:
        names = {sbom.part_name for sbom in self.sboms}
        if len(names) != len(self.sboms):
            raise ValueError("duplicate_sbom_part_name")
        if names & {"archive", "metadata"}:
            raise ValueError("reserved_sbom_part_name")
        return self


class SnapshotReceipt(ApiModel):
    snapshot_id: Digest
    revision: GitRevision


class CreateRunRequest(ApiModel):
    snapshot_id: Digest
    profile_id: AnalyzerKey
    profile_version: _ProfileVersion
    ci_run_id: str = Field(min_length=1, pattern=r"^[^\x00]+$")


class RunAccepted(ApiModel):
    run_id: UUID
    status: RunStatus


class ExecutionStatus(ApiModel):
    execution_id: UUID
    step_key: AnalyzerKey
    analyzer_key: AnalyzerKey
    target_id: Digest
    status: RunStatus


class RunStatusResponse(RunAccepted):
    snapshot_id: Digest
    profile_id: AnalyzerKey
    profile_version: _ProfileVersion
    executions: tuple[ExecutionStatus, ...] = ()


class RunReportResponse(ApiModel):
    run_id: UUID
    snapshot_id: Digest
    profile_id: AnalyzerKey
    profile_version: _ProfileVersion
    outcome: RunOutcome
    results: tuple[AnalyzerResult, ...] = ()
    omissions: tuple[PlanOmission, ...] = ()


class ExecutionCoverage(ApiModel):
    execution_id: UUID
    result_id: UUID
    coverage_detail: FileCoverageDetail | None


class RunCoverageResponse(ApiModel):
    run_id: UUID
    snapshot_id: Digest
    results: tuple[ExecutionCoverage, ...]


class ProjectApiError(ApiModel):
    code: ErrorCode
