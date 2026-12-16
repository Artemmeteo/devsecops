import asyncio
import os
from datetime import timedelta
from uuid import uuid4

import asyncpg
import pytest
from project_review.application.budget import (
    ReviewBudget,
    ReviewBudgetExhausted,
    ReviewBudgetLimits,
    ReviewBudgetReservation,
)

from agenticsec.application.ports.project_review import (
    ReviewBudgetLeaseLostError,
    ReviewExecutionClaim,
    ReviewJobMessage,
    ReviewStoreError,
    ReviewSubmission,
)
from agenticsec.infrastructure.project_review.postgres import PostgresReviewStore
from tests.test_project_review_dispatch_postgres import expire_execution
from tests.test_project_review_dispatch_postgres import job as job
from tests.test_project_review_dispatch_postgres import worker as worker
from tests.test_project_reviews_postgres import submission
from tests.test_project_runs_postgres import cluster as cluster
from tests.test_project_runs_postgres import pool as pool

pytestmark = pytest.mark.skipif(
    os.getenv("PROJECT_RUNS_TEST_POSTGRES") != "1", reason="requires a temporary PostgreSQL cluster"
)


@pytest.fixture
async def job_v2(pool: asyncpg.Pool) -> ReviewJobMessage:
    original = await submission(pool)
    review = ReviewSubmission.model_validate(
        original.model_dump()
        | {"workflow_version": 2, "data_mode": None, "idempotency_key": "budget"}
    )
    await PostgresReviewStore(pool, 5).submit(review)
    return ReviewJobMessage(schema_version=1, review_id=review.review_id, dispatch_generation=1)


async def budget_state(pool: asyncpg.Pool, message: ReviewJobMessage) -> asyncpg.Record:
    row = await pool.fetchrow(
        """SELECT review_budget_expires_at, review_budget_max_requests, review_budget_max_tokens,
                  model_requests_used, model_tokens_charged, last_reconciled_request
           FROM project_reviews WHERE review_id=$1""",
        message.review_id,
    )
    assert row is not None
    return row


async def test_budget_opens_only_for_v2_under_a_claim_and_uses_db_time(pool, worker, job_v2, job):
    with pytest.raises(ReviewBudgetLeaseLostError, match=r"^lease_lost$"):
        await worker.open_budget(job_v2, uuid4(), ReviewBudgetLimits())
    assert tuple(await budget_state(pool, job_v2)) == (None, None, None, 0, 0, 0)

    claim_v1 = await worker.claim(job)
    assert isinstance(claim_v1, ReviewExecutionClaim)
    with pytest.raises(ReviewStoreError, match=r"^review_budget_requires_workflow_v2$"):
        await worker.open_budget(job, claim_v1.lease_token, ReviewBudgetLimits())
    assert tuple(await budget_state(pool, job)) == (None, None, None, 0, 0, 0)

    await pool.execute(
        """UPDATE project_reviews SET created_at=clock_timestamp()-interval '1 hour'
           WHERE review_id=$1""",
        job_v2.review_id,
    )
    claim = await worker.claim(job_v2)
    assert isinstance(claim, ReviewExecutionClaim)
    assert tuple(await budget_state(pool, job_v2)) == (None, None, None, 0, 0, 0)
    before_open = await pool.fetchval("SELECT clock_timestamp()")
    opened = await worker.open_budget(job_v2, claim.lease_token, ReviewBudgetLimits())
    after_open = await pool.fetchval("SELECT clock_timestamp()")
    expires, max_requests, max_tokens, requests, charged, last = await budget_state(pool, job_v2)
    deadline = timedelta(seconds=240)
    assert before_open + deadline <= expires <= after_open + deadline
    assert (max_requests, max_tokens, requests, charged, last) == (48, 240_000, 0, 0, 0)
    assert 0 < opened.remaining_seconds <= 240


async def test_redelivery_uses_pinned_budget_and_committed_unmeasured_charge(pool, worker, job_v2):
    claim = await worker.claim(job_v2)
    assert isinstance(claim, ReviewExecutionClaim)
    limits = ReviewBudgetLimits(max_requests=3, max_tokens=100)
    opened = await worker.open_budget(job_v2, claim.lease_token, limits)
    budget = ReviewBudget(opened.ledger, opened.limits, remaining_seconds=opened.remaining_seconds)
    first = await budget.reserve(40)
    assert (first.request_number, first.estimated_tokens) == (1, 40)
    await budget.reconcile(first, 25)
    unknown = await budget.reserve(50)
    state = await budget_state(pool, job_v2)
    assert tuple(state)[1:] == (3, 100, 2, 75, 1)

    assert (
        await worker.schedule_retry(
            job_v2, claim.lease_token, "review_role_unavailable", timedelta(0)
        )
        == "retry_scheduled"
    )
    redelivery = job_v2.model_copy(update={"dispatch_generation": 2})
    new_claim = await worker.claim(redelivery)
    assert isinstance(new_claim, ReviewExecutionClaim)
    changed = ReviewBudgetLimits(max_requests=20, max_tokens=10_000, deadline_seconds=500)
    reopened = await worker.open_budget(redelivery, new_claim.lease_token, changed)
    assert reopened.limits.max_requests == 3 and reopened.limits.max_tokens == 100
    assert 0 < reopened.remaining_seconds <= opened.remaining_seconds
    assert await budget_state(pool, redelivery) == state

    with pytest.raises(ReviewBudgetLeaseLostError, match=r"^lease_lost$"):
        await opened.ledger.reserve(1)
    with pytest.raises(ReviewBudgetLeaseLostError, match=r"^lease_lost$"):
        await opened.ledger.reconcile(unknown, 0)
    await reopened.ledger.reconcile(unknown, 0)
    assert await budget_state(pool, redelivery) == state

    assert await reopened.ledger.reserve(26) == "review_token_budget_exhausted"
    assert await budget_state(pool, redelivery) == state
    latest = await reopened.ledger.reserve(25)
    assert isinstance(latest, ReviewBudgetReservation) and latest.request_number == 3
    await reopened.ledger.reconcile(latest, 40)
    await reopened.ledger.reconcile(latest, 0)
    assert await reopened.ledger.reserve(1) == "review_request_budget_exhausted"
    assert tuple(await budget_state(pool, redelivery)) == (state[0], 3, 100, 3, 115, 3)


async def test_concurrent_deliveries_and_reserves_share_one_budget(pool, worker, job_v2):
    claims = await asyncio.gather(*(worker.claim(job_v2) for _ in range(5)))
    assert claims.count("busy") == 4
    (owner,) = (claim for claim in claims if isinstance(claim, ReviewExecutionClaim))
    limits = ReviewBudgetLimits(max_requests=1)
    handles = await asyncio.gather(
        worker.open_budget(job_v2, owner.lease_token, limits),
        worker.open_budget(job_v2, owner.lease_token, limits),
    )
    reservations = await asyncio.gather(*(handle.ledger.reserve(600) for handle in handles))
    (reservation,) = (item for item in reservations if isinstance(item, ReviewBudgetReservation))
    assert reservation.request_number == 1
    assert reservations.count("review_request_budget_exhausted") == 1
    assert tuple(await budget_state(pool, job_v2))[3:] == (1, 600, 0)
    await asyncio.gather(*(handle.ledger.reconcile(reservation, 15) for handle in handles))
    assert tuple(await budget_state(pool, job_v2))[3:] == (1, 15, 1)


async def test_takeover_fences_stale_lease_and_noncurrent_reservations(pool, worker, job_v2):
    claim = await worker.claim(job_v2)
    assert isinstance(claim, ReviewExecutionClaim)
    opened = await worker.open_budget(job_v2, claim.lease_token, ReviewBudgetLimits())
    previous = await opened.ledger.reserve(10)
    assert isinstance(previous, ReviewBudgetReservation)
    await expire_execution(pool, job_v2)
    with pytest.raises(ReviewBudgetLeaseLostError):
        await worker.open_budget(job_v2, claim.lease_token, ReviewBudgetLimits())

    replacement = await worker.claim(job_v2)
    assert isinstance(replacement, ReviewExecutionClaim)
    assert replacement.message == job_v2 and replacement.lease_token != claim.lease_token
    reopened = await worker.open_budget(job_v2, replacement.lease_token, ReviewBudgetLimits())
    await reopened.ledger.reconcile(previous, 0)
    assert tuple(await budget_state(pool, job_v2))[3:] == (1, 10, 0)
    earlier = await reopened.ledger.reserve(20)
    latest = await reopened.ledger.reserve(30)
    assert isinstance(earlier, ReviewBudgetReservation) and isinstance(
        latest, ReviewBudgetReservation
    )
    assert (earlier.request_number, latest.request_number) == (2, 3)
    with pytest.raises(ReviewBudgetLeaseLostError):
        await opened.ledger.reserve(1)
    with pytest.raises(ReviewBudgetLeaseLostError):
        await opened.ledger.reconcile(latest, 0)
    await reopened.ledger.reconcile(earlier, 0)
    assert tuple(await budget_state(pool, job_v2))[3:] == (3, 60, 0)
    await reopened.ledger.reconcile(latest, 5)
    assert tuple(await budget_state(pool, job_v2))[3:] == (3, 35, 3)


async def test_reservation_cannot_be_reconciled_for_another_review(pool, worker, job_v2):
    original = await submission(pool, project="other")
    receipt = await PostgresReviewStore(pool, 5).submit(
        original.model_copy(update={"workflow_version": 2, "data_mode": None})
    )
    other_job = ReviewJobMessage(
        schema_version=1, review_id=receipt.review_id, dispatch_generation=1
    )
    reservations = []
    ledgers = []
    for message in (job_v2, other_job):
        claim = await worker.claim(message)
        assert isinstance(claim, ReviewExecutionClaim)
        opened = await worker.open_budget(message, claim.lease_token, ReviewBudgetLimits())
        reservation = await opened.ledger.reserve(25)
        assert isinstance(reservation, ReviewBudgetReservation)
        reservations.append(reservation)
        ledgers.append(opened.ledger)

    await ledgers[1].reconcile(reservations[0], 5)
    assert tuple(await budget_state(pool, other_job))[3:] == (1, 25, 0)
    await ledgers[1].reconcile(reservations[1], 5)
    assert tuple(await budget_state(pool, other_job))[3:] == (1, 5, 1)
    assert tuple(await budget_state(pool, job_v2))[3:] == (1, 25, 0)


async def test_deadline_elapsed_during_retry_is_not_extended(pool, worker, job_v2):
    claim = await worker.claim(job_v2)
    assert isinstance(claim, ReviewExecutionClaim)
    limits = ReviewBudgetLimits(max_requests=1, max_tokens=1)
    opened = await worker.open_budget(job_v2, claim.lease_token, limits)
    assert isinstance(await opened.ledger.reserve(1), ReviewBudgetReservation)
    assert (
        await worker.schedule_retry(
            job_v2, claim.lease_token, "review_role_unavailable", timedelta(0)
        )
        == "retry_scheduled"
    )
    await pool.execute(
        """UPDATE project_reviews SET review_budget_expires_at=clock_timestamp()-interval '1 second'
           WHERE review_id=$1""",
        job_v2.review_id,
    )
    state = await budget_state(pool, job_v2)
    redelivery = job_v2.model_copy(update={"dispatch_generation": 2})
    new_claim = await worker.claim(redelivery)
    assert isinstance(new_claim, ReviewExecutionClaim)
    reopened = await worker.open_budget(redelivery, new_claim.lease_token, ReviewBudgetLimits())
    assert reopened.remaining_seconds == 0
    assert await reopened.ledger.reserve(1) == "review_deadline_exhausted"
    budget = ReviewBudget(
        reopened.ledger, reopened.limits, remaining_seconds=reopened.remaining_seconds
    )
    with pytest.raises(ReviewBudgetExhausted, match=r"^review_deadline_exhausted$"):
        await budget.reserve(1)
    assert await budget_state(pool, redelivery) == state


async def test_budget_schema_rejects_invalid_counters_and_partial_initialization(pool, job_v2):
    for sql in (
        "UPDATE project_reviews SET model_requests_used=-1",
        "UPDATE project_reviews SET model_tokens_charged=-1",
        "UPDATE project_reviews SET last_reconciled_request=-1",
        "UPDATE project_reviews SET last_reconciled_request=1",
        "UPDATE project_reviews SET model_tokens_charged=1",
        "UPDATE project_reviews SET review_budget_max_tokens=100",
    ):
        with pytest.raises(asyncpg.CheckViolationError):
            await pool.execute(sql)
    assert tuple(await budget_state(pool, job_v2)) == (None, None, None, 0, 0, 0)
