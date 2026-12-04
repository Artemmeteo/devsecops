from typing import Annotated, Literal, Self

from pydantic import AfterValidator, Field, field_validator, model_validator

from agenticsec.project_inputs.models import relative_path

from .jobs import CheckKind, RuleBundleRef, WorkerPool
from .jobs import Requirement as Requirement
from .models import AnalyzerKey, RunModel

type TargetKind = Literal["source_tree", "sbom", "oci_image"]


class ProfileStep(RunModel):
    step_key: AnalyzerKey
    analyzer_key: AnalyzerKey
    check_kind: CheckKind
    worker_pool: WorkerPool
    target_kind: TargetKind
    requirement: Requirement
    timeout_seconds: int = Field(gt=0, strict=True)
    source_root: Annotated[str, AfterValidator(relative_path)] | None = None
    rules: RuleBundleRef | None = None

    @model_validator(mode="after")
    def check_source_root(self) -> Self:
        if self.source_root is not None and self.target_kind != "source_tree":
            raise ValueError("source_root_requires_source_tree")
        return self


class ProfileRef(RunModel):
    profile_id: AnalyzerKey = Field(strict=True)
    profile_version: int = Field(ge=1, strict=True)


class AnalyzerProfile(ProfileRef):
    steps: tuple[ProfileStep, ...] = Field(min_length=1)

    @field_validator("steps", mode="before")
    @classmethod
    def require_ordered_steps(cls, value: object) -> object:
        if isinstance(value, (set, frozenset)):
            raise ValueError("unordered_steps")  # noqa: TRY004 - Pydantic wraps ValueError.
        return value

    @model_validator(mode="after")
    def check_step_keys(self) -> Self:
        if len({step.step_key for step in self.steps}) != len(self.steps):
            raise ValueError("duplicate_step_key")
        return self
