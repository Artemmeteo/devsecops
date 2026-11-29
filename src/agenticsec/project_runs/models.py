from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import AnyUrl, AwareDatetime, BaseModel, ConfigDict, Field, JsonValue, model_validator

from agenticsec.project_inputs.models import Digest

AnalyzerKey = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")]
ErrorCode = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")]


class RunModel(BaseModel):
    model_config = ConfigDict(
        frozen=True, extra="forbid", hide_input_in_errors=True, allow_inf_nan=False
    )


class ArtifactRef(RunModel):
    artifact_type: str = Field(min_length=1)
    uri: AnyUrl = Field(repr=False)
    sha256: Digest


class ResultArtifact(ArtifactRef):
    id: UUID
    attempt_id: UUID


class AttemptOutcome(RunModel):
    status: Literal["succeeded", "failed"]
    error_code: ErrorCode | None = None
    result: JsonValue = Field(default=None, repr=False)
    artifacts: tuple[ArtifactRef, ...] = ()

    @model_validator(mode="after")
    def check_error_code(self) -> Self:
        if (self.status == "failed") != (self.error_code is not None):
            raise ValueError("only_failed_attempts_require_error_codes")
        return self


class Attempt(RunModel):
    id: UUID
    execution_id: UUID
    number: int = Field(ge=1)
    status: Literal["running", "succeeded", "failed"]
    started_at: AwareDatetime
    finished_at: AwareDatetime | None
    error_code: ErrorCode | None
    result: JsonValue = Field(repr=False)
    artifacts: tuple[ResultArtifact, ...] = ()


class AnalyzerExecution(RunModel):
    id: UUID
    run_id: UUID
    analyzer_key: AnalyzerKey
    attempts: tuple[Attempt, ...] = ()


class ProjectRun(RunModel):
    id: UUID
    project_id: str = Field(min_length=1)
    snapshot_id: Digest
    executions: tuple[AnalyzerExecution, ...] = ()
