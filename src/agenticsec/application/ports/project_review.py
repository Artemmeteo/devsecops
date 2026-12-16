"""Contracts for submitting reviews and reading their history."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal, Protocol, Self
from uuid import UUID

from project_review.application.budget import ReviewBudgetLedger, ReviewBudgetLimits
from project_review.models import (
    DataMode,
    ErrorCode,
    ReviewInput,
    ReviewModel,
    ReviewResult,
    ReviewResultPayload,
    ScanRef,
    Version,
)
from pydantic import Field, field_validator, model_validator

type ReviewStatus = Literal["pending_dispatch", "queued", "running", "finished", "failed"]


def _check_data_mode(workflow_version: int, data_mode: DataMode | None) -> None:
    if (workflow_version == 2) != (data_mode is None):
        raise ValueError("review_invalid_data_mode")


class ReviewSubmission(ReviewModel):
    review_id: UUID
    scan: ScanRef
    idempotency_key: str = Field(min_length=1, repr=False)
    workflow_version: Version
    data_mode: DataMode | None = "metadata_only"

    @model_validator(mode="after")
    def check_data_mode(self) -> Self:
        _check_data_mode(self.workflow_version, self.data_mode)
        return self


class ReviewReceipt(ReviewModel):
    review_id: UUID
    status: ReviewStatus
    replayed: bool


class StoredReview(ReviewModel):
    review_id: UUID
    scan: ScanRef
    workflow_version: Version
    data_mode: DataMode | None
    status: ReviewStatus
    dispatch_generation: int = Field(gt=0)
    created_at: datetime
    finished_at: datetime | None
    result: ReviewResultPayload | None
    error_code: ErrorCode | None

    @model_validator(mode="after")
    def check_data_mode(self) -> Self:
        _check_data_mode(self.workflow_version, self.data_mode)
        return self


class ReviewStoreError(Exception):
    """Review persistence or stored identity is invalid."""


class ReviewBudgetLeaseLostError(ReviewStoreError):
    """The delivery can no longer use this review's budget."""

    def __init__(self) -> None:
        super().__init__("lease_lost")


class ReviewIdempotencyConflictError(ReviewStoreError):
    """Another run in this project owns the key."""


class ReviewAdmissionFullError(ReviewStoreError):
    """The database-wide unfinished review limit has been reached."""


class ReviewStore(Protocol):
    async def submit(self, submission: ReviewSubmission) -> ReviewReceipt: ...

    async def get_review(
        self, review_id: UUID, allowed_projects: frozenset[str]
    ) -> StoredReview | None: ...


class ReviewJobMessage(ReviewModel):
    schema_version: Literal[1]
    review_id: UUID
    dispatch_generation: Version

    @field_validator("schema_version", mode="before")
    @classmethod
    def check_version_type(cls, value: object) -> int:
        if type(value) is not int:
            raise ValueError("invalid_schema_version")
        return value


class ReviewOutboxClaim(ReviewModel):
    message: ReviewJobMessage
    lease_token: UUID = Field(repr=False)
    outbox_wait_ms: int | None = Field(default=None, ge=0)
    publish_count: int = Field(ge=0)
    publish_window: timedelta = Field(ge=timedelta(0))


type ReviewPublishOutcome = Literal["confirmed", "rejected", "unroutable", "unknown"]
type ReviewDispatchOutcome = ReviewPublishOutcome | Literal["expired"]
type ReviewSettleResult = Literal["confirmed", "retry_scheduled", "failed", "stale"]


class ReviewJobPublisher(Protocol):
    async def publish(self, message: ReviewJobMessage) -> ReviewPublishOutcome: ...


class ReviewOutboxStore(Protocol):
    async def claim_next(self) -> ReviewOutboxClaim | None:
        """Return a committed lease. Settle a zero publish window as expired."""
        ...

    async def settle(
        self, claim: ReviewOutboxClaim, outcome: ReviewDispatchOutcome, retry_delay: timedelta
    ) -> ReviewSettleResult: ...


class ReviewExecutionClaim(ReviewModel):
    message: ReviewJobMessage
    lease_token: UUID = Field(repr=False)
    attempt_count: Version
    scan: ScanRef
    workflow_version: Version
    data_mode: DataMode | None

    @model_validator(mode="after")
    def check_data_mode(self) -> Self:
        _check_data_mode(self.workflow_version, self.data_mode)
        return self


type ReviewDeliveryOutcome = Literal["finished", "failed", "superseded", "busy", "invalid_delivery"]
type ReviewClaimResult = ReviewExecutionClaim | ReviewDeliveryOutcome
type ReviewRenewResult = Literal["renewed", "lease_lost"]
type ReviewCompleteResult = Literal["finished", "lease_lost", "invalid_result"]
type ReviewFailResult = Literal["failed", "lease_lost"]
type ReviewRetryResult = Literal["retry_scheduled", "failed", "lease_lost"]


@dataclass(frozen=True)
class OpenedReviewBudget:
    """Lease-bound ledger with pinned request and token limits and DB time remaining."""

    ledger: ReviewBudgetLedger
    limits: ReviewBudgetLimits
    remaining_seconds: float


class ReviewExecutionStore(Protocol):
    async def claim(self, message: ReviewJobMessage) -> ReviewClaimResult: ...

    async def open_budget(
        self, message: ReviewJobMessage, lease_token: UUID, limits: ReviewBudgetLimits
    ) -> OpenedReviewBudget:
        """Initialize or read the v2 budget for the current lease."""
        ...

    async def renew(self, message: ReviewJobMessage, lease_token: UUID) -> ReviewRenewResult: ...

    async def complete(
        self, message: ReviewJobMessage, lease_token: UUID, result: ReviewResultPayload
    ) -> ReviewCompleteResult: ...

    async def fail(
        self, message: ReviewJobMessage, lease_token: UUID, reason_code: ErrorCode
    ) -> ReviewFailResult: ...

    async def schedule_retry(
        self, message: ReviewJobMessage, lease_token: UUID, reason_code: ErrorCode, delay: timedelta
    ) -> ReviewRetryResult: ...

    async def finalize_dead_letter(self, message: ReviewJobMessage) -> ReviewDeliveryOutcome: ...


class ReviewRunner(Protocol):
    async def run(self, review: ReviewInput) -> ReviewResult: ...
