import asyncio
from uuid import UUID

import pytest
from pydantic import ValidationError

from project_review.application.budget import (
    InMemoryReviewBudgetLedger,
    ReviewBudget,
    ReviewBudgetExhausted,
    ReviewBudgetLimits,
    ReviewBudgetReservation,
)


class Clock:
    now = 100.0

    def __call__(self) -> float:
        return self.now


def test_default_review_limits() -> None:
    assert ReviewBudgetLimits().model_dump() == {
        "max_requests": 48,
        "max_tokens": 240_000,
        "deadline_seconds": 240,
        "network_timeout_seconds": 45,
    }


@pytest.mark.parametrize(
    "values",
    [
        {"max_requests": 0},
        {"max_requests": True},
        {"max_tokens": -1},
        {"deadline_seconds": 0},
        {"deadline_seconds": float("inf")},
        {"network_timeout_seconds": -1},
        {"network_timeout_seconds": float("nan")},
    ],
)
def test_budget_limits_require_positive_finite_values(values: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ReviewBudgetLimits.model_validate(values)


async def test_reconciles_down_and_up_without_refunding_requests() -> None:
    limits = ReviewBudgetLimits(max_requests=3, max_tokens=100)
    ledger = InMemoryReviewBudgetLedger(UUID(int=1), limits)
    budget = ReviewBudget(ledger, limits, clock=Clock())
    with pytest.raises(ReviewBudgetExhausted, match=r"^review_token_budget_exhausted$"):
        await budget.reserve(101)
    assert (ledger.requests_used, ledger.tokens_used) == (0, 0)
    first = await budget.reserve(100)
    assert first == ReviewBudgetReservation(ledger.review_id, 1, 100)
    with pytest.raises(ReviewBudgetExhausted, match=r"^review_token_budget_exhausted$"):
        await budget.reserve(1)
    await budget.reconcile(first, 20)
    second = await budget.reserve(80)
    assert second.request_number == 2 and ledger.tokens_used == 100
    await budget.reconcile(second, 91)
    await budget.reconcile(second, 91)
    assert ledger.tokens_used == 111
    with pytest.raises(ReviewBudgetExhausted, match=r"^review_token_budget_exhausted$"):
        await budget.reserve(1)
    await budget.reconcile(first, 0)
    assert (ledger.requests_used, ledger.tokens_used) == (2, 111)


async def test_deadline_counts_time_before_the_role_and_prevents_reservation() -> None:
    clock = Clock()
    limits = ReviewBudgetLimits(deadline_seconds=30)
    ledger = InMemoryReviewBudgetLedger(UUID(int=1), limits)
    budget = ReviewBudget(ledger, limits, clock=clock)
    clock.now += 29
    assert budget.remaining_seconds == 1 and (await budget.reserve(3)).request_number == 1
    clock.now += 1
    with pytest.raises(ReviewBudgetExhausted, match=r"^review_deadline_exhausted$"):
        await budget.reserve(3)
    assert (ledger.requests_used, ledger.tokens_used) == (1, 3)


async def test_restarting_attempt_keeps_reservations_in_review_ledger() -> None:
    clock = Clock()
    limits = ReviewBudgetLimits(max_requests=1, deadline_seconds=1)
    ledger = InMemoryReviewBudgetLedger(UUID(int=1), limits)
    first = ReviewBudget(ledger, limits, clock=clock)
    assert (await first.reserve(5)).request_number == 1
    clock.now += 1
    second = ReviewBudget(ledger, limits, remaining_seconds=0.25, clock=clock)
    assert second.remaining_seconds == 0.25
    with pytest.raises(ReviewBudgetExhausted, match=r"^review_request_budget_exhausted$"):
        await second.reserve(5)


async def test_only_one_concurrent_reservation_fits() -> None:
    limits = ReviewBudgetLimits(max_requests=1)
    ledger = InMemoryReviewBudgetLedger(UUID(int=1), limits)
    results = await asyncio.gather(ledger.reserve(10), ledger.reserve(10))
    assert results == [
        ReviewBudgetReservation(ledger.review_id, 1, 10),
        "review_request_budget_exhausted",
    ]


async def test_deadline_cancels_wait_without_losing_reservation() -> None:
    limits = ReviewBudgetLimits(deadline_seconds=0.02)
    ledger = InMemoryReviewBudgetLedger(UUID(int=1), limits)
    budget = ReviewBudget(ledger, limits)
    with pytest.raises(ReviewBudgetExhausted, match=r"^review_deadline_exhausted$"):
        async with budget.within_deadline():
            assert (await budget.reserve(12)).request_number == 1
            await asyncio.Event().wait()
    assert (ledger.requests_used, ledger.tokens_used) == (1, 12)
