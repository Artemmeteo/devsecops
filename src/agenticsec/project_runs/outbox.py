from datetime import timedelta
from typing import Literal, Protocol
from uuid import UUID

from pydantic import Field

from .jobs import WorkerPool
from .models import RunModel


class ProjectJobMessage(RunModel):
    """Version 1 of the job delivery body. Routing metadata belongs to the publisher."""

    execution_id: UUID
    dispatch_generation: int = Field(strict=True, ge=1)


class OutboxClaim(RunModel):
    message: ProjectJobMessage
    worker_pool: WorkerPool
    lease_token: UUID = Field(repr=False)
    publish_count: int = Field(ge=0)
    publish_window: timedelta = Field(ge=timedelta(0))


type PublishOutcome = Literal["confirmed", "rejected", "unroutable", "unknown"]
type DispatchOutcome = PublishOutcome | Literal["expired"]
type SettleResult = Literal["confirmed", "retry_scheduled", "failed", "stale"]


class OutboxStore(Protocol):
    async def claim_next(self, pool: WorkerPool) -> OutboxClaim | None: ...

    async def settle(
        self, claim: OutboxClaim, outcome: DispatchOutcome, retry_delay: timedelta
    ) -> SettleResult: ...


class JobPublisher(Protocol):
    async def publish(
        self, message: ProjectJobMessage, *, worker_pool: WorkerPool
    ) -> PublishOutcome:
        """Use mandatory routing and publisher confirms. A lost confirmation is unknown."""
        ...
