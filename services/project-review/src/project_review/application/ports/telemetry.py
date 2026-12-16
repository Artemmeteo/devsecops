from collections.abc import Callable, Generator
from contextlib import AbstractContextManager, contextmanager, nullcontext, suppress
from typing import Annotated, Literal, NewType, Protocol

from pydantic import Field

from project_review.application.errors import WorkflowErrorCode
from project_review.models import (
    DataMode,
    ModelId,
    ReviewModel,
    ReviewNotProcessedReason,
    Role,
    Version,
)

type TelemetryProvider = Literal["openrouter", "education_gateway"]
ToolName = NewType("ToolName", str)
type ToolExecutionOutcome = Literal["ok", "unavailable", "retry_requested", "error", "cancelled"]
type ToolValidationOutcome = Literal["invalid_arguments"]
type OutputStage = Literal["validation", "processing"]
type ScopeOutcome = Literal["completed", "failed", "cancelled"]
type WorkflowOutcome = ScopeOutcome | Literal["partial"]
type RetryableScopeOutcome = ScopeOutcome | Literal["retry_requested"]
type RoleErrorCode = (
    Literal["review_role_unavailable", "review_role_failed", "unexpected_error"]
    | ReviewNotProcessedReason
)
type WorkflowObservationErrorCode = WorkflowErrorCode | RoleErrorCode | Literal["review_timeout"]
type ModelRequestErrorCode = (
    Literal["model_unavailable", "model_request_failed"] | ReviewNotProcessedReason
)
type TelemetryScope[T] = AbstractContextManager[Callable[[T], None] | None]
Count = Annotated[int, Field(ge=0)]


class _Observation[Outcome](ReviewModel):
    duration_seconds: float = Field(ge=0, allow_inf_nan=False)
    outcome: Outcome


class WorkflowObservation(_Observation[WorkflowOutcome]):
    processed_groups: Count
    deferred_groups: Count
    error_code: WorkflowObservationErrorCode | None = None


class RoleObservation(_Observation[ScopeOutcome]):
    requests: Count | None = None
    tool_calls: Count | None = None
    error_code: RoleErrorCode | None = None


class ModelRequestObservation(_Observation[RetryableScopeOutcome]):
    input_tokens: Count | None = None
    output_tokens: Count | None = None
    charged_tokens: Count | None = Field(default=None, exclude_if=lambda value: value is None)
    error_code: ModelRequestErrorCode | None = None


class ToolExecutionObservation(_Observation[ToolExecutionOutcome]):
    """The result of one call that reached the execution hook."""


class OutputObservation(_Observation[RetryableScopeOutcome]):
    """The result of one output stage."""


class ReviewTelemetry(Protocol):
    def workflow(
        self, *, data_mode: DataMode | None, workflow_version: Version
    ) -> TelemetryScope[WorkflowObservation]: ...

    def role(
        self, *, role: Role, provider: TelemetryProvider, model_id: ModelId, prompt_version: Version
    ) -> TelemetryScope[RoleObservation]: ...

    def model_request(
        self, *, role: Role, provider: TelemetryProvider, model_id: ModelId
    ) -> TelemetryScope[ModelRequestObservation]: ...

    def tool_execution(
        self, *, role: Role, tool: ToolName
    ) -> TelemetryScope[ToolExecutionObservation]: ...

    def tool_validation_error(
        self, *, role: Role, tool: ToolName, outcome: ToolValidationOutcome
    ) -> None: ...

    def output(self, *, stage: OutputStage) -> TelemetryScope[OutputObservation]: ...


class NoOpReviewTelemetry:
    def workflow(
        self, *, data_mode: DataMode | None, workflow_version: Version
    ) -> TelemetryScope[WorkflowObservation]:
        return nullcontext()

    def role(
        self, *, role: Role, provider: TelemetryProvider, model_id: ModelId, prompt_version: Version
    ) -> TelemetryScope[RoleObservation]:
        return nullcontext()

    def model_request(
        self, *, role: Role, provider: TelemetryProvider, model_id: ModelId
    ) -> TelemetryScope[ModelRequestObservation]:
        return nullcontext()

    def tool_execution(
        self, *, role: Role, tool: ToolName
    ) -> TelemetryScope[ToolExecutionObservation]:
        return nullcontext()

    def tool_validation_error(
        self, *, role: Role, tool: ToolName, outcome: ToolValidationOutcome
    ) -> None:
        pass

    def output(self, *, stage: OutputStage) -> TelemetryScope[OutputObservation]:
        return nullcontext()


@contextmanager
def observe[T](
    open_scope: Callable[[], TelemetryScope[T]],
) -> Generator[Callable[[Callable[[], T]], None]]:
    """Isolate each telemetry operation and close scopes without exposing task exceptions."""
    scope = None
    write = None
    with suppress(Exception):
        candidate = open_scope()
        write = candidate.__enter__()
        scope = candidate

    def record(observation: Callable[[], T]) -> None:
        if write is not None:
            with suppress(Exception):
                write(observation())

    try:
        yield record
    finally:
        if scope is not None:
            with suppress(Exception):
                scope.__exit__(None, None, None)
