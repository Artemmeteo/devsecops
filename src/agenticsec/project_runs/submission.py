from typing import Literal, Protocol
from uuid import UUID

from pydantic import Field

from agenticsec.project_inputs.models import Digest

from .models import RunModel
from .planning import RunPlan
from .port import RunStoreError


class RunSubmission(RunModel):
    plan: RunPlan
    ci_run_id: str = Field(min_length=1)
    idempotency_key: str = Field(min_length=1, repr=False)
    request_hash: Digest


class SubmissionReceipt(RunModel):
    run_id: UUID
    replayed: bool
    initial_status: Literal["pending_dispatch", "finished"] = "pending_dispatch"


class IdempotencyConflictError(RunStoreError):
    """The project has already accepted another request under this key."""


class RunAdmissionFullError(RunStoreError):
    """At least one requested pool lacks capacity for this plan."""


class RunSubmissionStore(Protocol):
    async def find_submission(
        self, project_id: str, idempotency_key: str, request_hash: Digest
    ) -> SubmissionReceipt | None:
        """Return a matching receipt, or raise IdempotencyConflictError for a different hash."""
        ...

    async def submit(self, submission: RunSubmission) -> SubmissionReceipt:
        """Atomically accept the plan or return the identity of a matching submission."""
        ...
