"""Typed observations across the Review dispatch and execution boundaries."""

from asyncio import CancelledError
from collections.abc import Callable, Generator
from contextlib import contextmanager, nullcontext
from time import monotonic
from typing import Literal, Protocol
from uuid import UUID

from project_review.application.ports.telemetry import TelemetryScope, observe
from pydantic import BaseModel, ConfigDict

from agenticsec.application.ports.project_review import (
    ReviewCompleteResult,
    ReviewDeliveryOutcome,
    ReviewDispatchOutcome,
    ReviewFailResult,
    ReviewRenewResult,
    ReviewRetryResult,
    ReviewSettleResult,
)

type Disposition = Literal["ack", "reject", "requeue"]


class _Observation(BaseModel):
    model_config = ConfigDict(
        strict=True, extra="forbid", revalidate_instances="always", hide_input_in_errors=True
    )

    status: Literal["completed", "error", "cancelled"] = "error"
    duration_ms: float = 0


class DispatchObservation(_Observation):
    publish_outcome: ReviewDispatchOutcome | None = None
    confirm_wait_ms: float | None = None
    settlement: ReviewSettleResult | None = None


class DeliveryObservation(_Observation):
    disposition: Disposition | None = None


class AttemptObservation(_Observation):
    renewal: ReviewRenewResult | None = None
    completion: ReviewCompleteResult | None = None
    failure: ReviewFailResult | None = None
    retry: ReviewRetryResult | None = None


class DeadLetterObservation(_Observation):
    finalization: ReviewDeliveryOutcome | None = None


class ProjectReviewTelemetry(Protocol):
    def dispatch(
        self, *, review_id: UUID, dispatch_generation: int, outbox_wait_ms: int | None
    ) -> TelemetryScope[DispatchObservation]:
        return nullcontext()

    def delivery(
        self, *, review_id: UUID, dispatch_generation: int, publish_to_receive_ms: int | None
    ) -> TelemetryScope[DeliveryObservation]:
        return nullcontext()

    def attempt(
        self, *, review_id: UUID, dispatch_generation: int, attempt_count: int
    ) -> TelemetryScope[AttemptObservation]:
        return nullcontext()

    def dlq(
        self, *, review_id: UUID, dispatch_generation: int
    ) -> TelemetryScope[DeadLetterObservation]:
        return nullcontext()


class NoOpProjectReviewTelemetry(ProjectReviewTelemetry):
    """Use the empty scopes by default."""


NO_TELEMETRY = NoOpProjectReviewTelemetry()


@contextmanager
def track[T: _Observation](
    open_scope: Callable[[], TelemetryScope[T]], observation: T
) -> Generator[T]:
    with observe(open_scope) as record:
        started = monotonic()
        try:
            yield observation
        except CancelledError:
            observation.status = "cancelled"
            raise
        else:
            observation.status = "completed"
        finally:
            observation.duration_ms = (monotonic() - started) * 1000
            record(lambda: type(observation).model_validate(observation))
