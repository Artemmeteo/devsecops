from enum import StrEnum
from typing import Literal, Self
from uuid import UUID

from pydantic import Field, field_validator, model_validator

from agenticsec.project_inputs.models import Digest

from .models import AnalyzerKey, RunModel
from .targets import AnalyzerTarget, target_id

type Requirement = Literal["required", "optional"]


class CheckKind(StrEnum):
    secrets = "secrets"
    sast = "sast"
    vulnerabilities = "vulnerabilities"
    misconfiguration = "misconfiguration"


class WorkerPool(StrEnum):
    secret = "secret"  # noqa: S105 - Worker pool name in the job schema.
    code = "code"
    config = "config"
    dependencies = "dependencies"
    image = "image"


class RuleBundleRef(RunModel):
    bundle_id: str = Field(min_length=1)
    version: str = Field(min_length=1)
    sha256: Digest


class AnalyzerJob(RunModel):
    schema_version: Literal[1] = 1
    project_id: str = Field(min_length=1)
    run_id: UUID
    execution_id: UUID
    snapshot_id: Digest
    profile_id: AnalyzerKey
    profile_version: int = Field(ge=1, strict=True)
    step_key: AnalyzerKey
    requirement: Requirement = "required"
    analyzer_key: AnalyzerKey
    check_kind: CheckKind
    worker_pool: WorkerPool
    target_id: Digest
    target: AnalyzerTarget
    timeout_seconds: int = Field(gt=0, strict=True)
    rules: RuleBundleRef | None = None

    @field_validator("schema_version", mode="before")
    @classmethod
    def check_schema_version_type(cls, value: object) -> int:
        if type(value) is not int:
            raise ValueError("invalid_schema_version")
        return value

    @model_validator(mode="after")
    def check_target_id(self) -> Self:
        if self.target_id != target_id(self.target):
            raise ValueError("target_id_mismatch")
        return self
