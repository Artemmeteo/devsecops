from datetime import timedelta
from typing import Literal, Protocol
from uuid import UUID

from pydantic import Field

from agenticsec.project_runs.jobs import AnalyzerJob, WorkerPool
from agenticsec.project_runs.models import ErrorCode, RunModel
from agenticsec.project_runs.results import AnalyzerResult


class ClaimedExecution(RunModel):
    job: AnalyzerJob
    attempt_id: UUID
    result_id: UUID
    lease_token: UUID = Field(repr=False)


type DeliveryOutcome = Literal["finished", "superseded", "busy", "invalid_delivery"]
type ClaimResult = ClaimedExecution | DeliveryOutcome
type RenewResult = Literal["renewed", "lease_lost"]
type CompleteResult = Literal["finished", "lease_lost", "invalid_result"]
type RetryResult = Literal["retry_scheduled", "finished", "lease_lost"]
type DeliveryFailure = Literal["dead_letter", "dispatch_failed"]


class ExecutionStore(Protocol):
    async def claim(
        self, execution_id: UUID, dispatch_generation: int, worker_pool: WorkerPool
    ) -> ClaimResult:
        """A superseded delivery can be acknowledged. A busy delivery still has a live owner."""
        ...

    async def renew(self, execution_id: UUID, lease_token: UUID) -> RenewResult: ...

    async def complete(
        self, execution_id: UUID, lease_token: UUID, result: AnalyzerResult
    ) -> CompleteResult: ...

    async def schedule_retry(
        self, execution_id: UUID, lease_token: UUID, reason_code: ErrorCode, delay: timedelta
    ) -> RetryResult:
        """Return retry_scheduled only after the new generation and its outbox row commit."""
        ...

    async def finalize_dead_letter(
        self,
        execution_id: UUID,
        dispatch_generation: int,
        worker_pool: WorkerPool,
        reason_code: DeliveryFailure = "dead_letter",
    ) -> DeliveryOutcome:
        """Finalize a dead letter or permanent send failure for this delivery."""
        ...
