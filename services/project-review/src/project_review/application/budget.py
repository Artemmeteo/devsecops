import asyncio
from collections.abc import AsyncGenerator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from math import isfinite
from time import monotonic
from typing import Protocol
from uuid import UUID

from pydantic import Field

from project_review.models import ReviewModel, ReviewNotProcessedReason


class ReviewBudgetLimits(ReviewModel):
    max_requests: int = Field(default=48, gt=0, le=2**31 - 1)
    max_tokens: int = Field(default=240_000, gt=0, le=2**63 - 1)
    deadline_seconds: float = Field(default=240.0, gt=0, allow_inf_nan=False)
    network_timeout_seconds: float = Field(default=45.0, gt=0, allow_inf_nan=False)


class ReviewBudgetExhausted(Exception):  # noqa: N818 - public name of the workflow signal.
    def __init__(self, code: ReviewNotProcessedReason) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class ReviewBudgetReservation:
    review_id: UUID
    request_number: int
    estimated_tokens: int


class ReviewBudgetLedger(Protocol):
    """Atomic accounting for one review ID, shared by both roles."""

    async def reserve(
        self, estimated_tokens: int
    ) -> ReviewBudgetReservation | ReviewNotProcessedReason:
        """Charge one attempt and its estimate, or deny without changing the ledger."""
        ...

    async def reconcile(self, reservation: ReviewBudgetReservation, actual_tokens: int) -> None:
        """Replace the latest charge once, including usage above the estimate."""
        ...


class InMemoryReviewBudgetLedger:
    """In-process ledger scoped to one review on one event loop."""

    def __init__(self, review_id: UUID, limits: ReviewBudgetLimits) -> None:
        self.review_id = review_id
        self._limits = limits
        self._last_reservation: ReviewBudgetReservation | None = None
        self._last_reconciled_request = 0
        self._tokens_used = 0

    @property
    def requests_used(self) -> int:
        return self._last_reservation.request_number if self._last_reservation is not None else 0

    @property
    def tokens_used(self) -> int:
        return self._tokens_used

    async def reserve(
        self, estimated_tokens: int
    ) -> ReviewBudgetReservation | ReviewNotProcessedReason:
        if type(estimated_tokens) is not int or estimated_tokens <= 0:
            raise ValueError("invalid_token_estimate")
        if self.requests_used >= self._limits.max_requests:
            return "review_request_budget_exhausted"
        if self._tokens_used + estimated_tokens > self._limits.max_tokens:
            return "review_token_budget_exhausted"
        reservation = ReviewBudgetReservation(
            self.review_id, self.requests_used + 1, estimated_tokens
        )
        self._last_reservation = reservation
        self._tokens_used += estimated_tokens
        return reservation

    async def reconcile(self, reservation: ReviewBudgetReservation, actual_tokens: int) -> None:
        if type(actual_tokens) is not int or actual_tokens < 0:
            raise ValueError("invalid_actual_tokens")
        if (
            reservation != self._last_reservation
            or reservation.request_number <= self._last_reconciled_request
        ):
            return
        self._tokens_used += actual_tokens - reservation.estimated_tokens
        self._last_reconciled_request = reservation.request_number


class ReviewBudget:
    """Local deadline and accounting for one review."""

    def __init__(
        self,
        ledger: ReviewBudgetLedger,
        limits: ReviewBudgetLimits,
        *,
        remaining_seconds: float | None = None,
        clock: Callable[[], float] = monotonic,
    ) -> None:
        duration = limits.deadline_seconds if remaining_seconds is None else remaining_seconds
        if not isfinite(duration) or duration < 0:
            raise ValueError("invalid_review_budget_remaining_time")
        self.limits = limits
        self._ledger = ledger
        self._clock = clock
        self._deadline = clock() + duration

    @property
    def remaining_seconds(self) -> float:
        return max(0.0, self._deadline - self._clock())

    def check_deadline(self) -> None:
        if self.remaining_seconds <= 0:
            raise ReviewBudgetExhausted("review_deadline_exhausted")

    @asynccontextmanager
    async def operation_timeout(self) -> AsyncGenerator[None]:
        """Bound the wait while allowing the workflow to retain a returned result."""
        remaining = self.remaining_seconds
        if remaining <= 0:
            raise ReviewBudgetExhausted("review_deadline_exhausted")
        timer = asyncio.timeout(remaining)
        try:
            async with timer:
                yield
        except TimeoutError:
            if not timer.expired():
                raise
            raise ReviewBudgetExhausted("review_deadline_exhausted") from None

    @asynccontextmanager
    async def within_deadline(self) -> AsyncGenerator[None]:
        """Also check the clock after a model exchange, before processing its output."""
        async with self.operation_timeout():
            yield
        self.check_deadline()

    async def reserve(self, estimated_tokens: int) -> ReviewBudgetReservation:
        self.check_deadline()
        reservation = await self._ledger.reserve(estimated_tokens)
        if not isinstance(reservation, ReviewBudgetReservation):
            raise ReviewBudgetExhausted(reservation)
        self.check_deadline()
        return reservation

    async def reconcile(self, reservation: ReviewBudgetReservation, actual_tokens: int) -> None:
        await self._ledger.reconcile(reservation, actual_tokens)
