import asyncio
import os
from datetime import timedelta
from importlib.resources import files
from uuid import UUID, uuid4

import asyncpg
import pytest
from project_review.models import (
    AssessedFinding,
    FindingRef,
    ReviewBatchResult,
    ReviewCoverageSummary,
    ReviewResult,
    ReviewResultV2,
    UnprocessedFinding,
)

from agenticsec.application.ports.project_review import (
    ReviewExecutionClaim,
    ReviewExecutionStore,
    ReviewJobMessage,
    ReviewOutboxStore,
    ReviewStoreError,
)
from agenticsec.infrastructure.project_review.postgres import PostgresReviewStore
from agenticsec.infrastructure.project_review.postgres_dispatch import (
    PostgresReviewExecutionStore,
    PostgresReviewOutboxStore,
)
from agenticsec.project_runs.migrate import migrate
from tests.test_project_reviews_postgres import submission
from tests.test_project_runs_postgres import cluster as cluster
from tests.test_project_runs_postgres import pool as pool

pytestmark = pytest.mark.skipif(
    os.getenv("PROJECT_RUNS_TEST_POSTGRES") != "1", reason="requires a temporary PostgreSQL cluster"
)
LEASE = timedelta(seconds=30)
WINDOW = timedelta(seconds=60)
NOW = timedelta(0)


@pytest.fixture
def sender(pool) -> ReviewOutboxStore:
    return PostgresReviewOutboxStore(pool, lease_duration=LEASE)


@pytest.fixture
def worker(pool) -> ReviewExecutionStore:
    return PostgresReviewExecutionStore(
        pool, lease_duration=LEASE, dispatch_timeout=WINDOW, max_attempts=2
    )


@pytest.fixture
async def job(pool):
    request = await submission(pool)
    await PostgresReviewStore(pool, 5, WINDOW).submit(request)
    return ReviewJobMessage(schema_version=1, review_id=request.review_id, dispatch_generation=1)


def partial_result_for(claim: ReviewExecutionClaim) -> ReviewResultV2:
    ref = FindingRef(execution_id=UUID(int=1), result_id=UUID(int=2), finding_id=UUID(int=3))
    return ReviewResultV2(
        schema_version=2,
        workflow_version=2,
        review_id=claim.message.review_id,
        scan=claim.scan,
        coverage_summary=ReviewCoverageSummary(outcome="completed", omissions=(), executions=()),
        batches=(
            ReviewBatchResult(
                group_id="batch-group",
                batch_index=1,
                assessments=(
                    AssessedFinding(
                        finding_ref=ref,
                        verdict="unsupported",
                        rationale="The version is outside the affected range",
                        evidence_kind="package_metadata",
                    ),
                    UnprocessedFinding(
                        finding_ref=ref.model_copy(update={"finding_id": UUID(int=4)}),
                        reason="review_deadline_exhausted",
                    ),
                ),
            ),
        ),
        recommendations=(),
        recommendation_gaps=(),
        over_budget_groups=(),
        role_provenance=(),
        outcome="partial",
    )


async def stored(pool, job):
    return await PostgresReviewStore(pool, 5).get_review(job.review_id, frozenset({"demo"}))


async def expire_execution(pool, job):
    await pool.execute(
        "UPDATE project_reviews SET execution_lease_expires_at=now() WHERE review_id=$1",
        job.review_id,
    )


async def test_upgrade_v3_refreshes_delivery_window_and_recovers_running_lease(cluster):
    dsn = cluster.rsplit("/", 1)[0] + "/upgrade_v3"
    async with asyncpg.create_pool(cluster, min_size=1) as admin:
        await admin.execute("CREATE DATABASE upgrade_v3")
    async with asyncpg.create_pool(dsn, min_size=1) as pool:
        directory = files("agenticsec.project_runs").joinpath("migrations")
        for name in (
            "0001_project_runs.sql",
            "0002_project_run_dispatch.sql",
            "0003_project_reviews.sql",
        ):
            await pool.execute(directory.joinpath(name).read_text(encoding="utf-8"))
        await pool.execute(
            "CREATE TABLE project_run_schema_migrations (version integer PRIMARY KEY);"
            "INSERT INTO project_run_schema_migrations VALUES (1), (2), (3)"
        )
        request = await submission(pool)
        for status in ("pending_dispatch", "running"):
            await pool.execute(
                """INSERT INTO project_reviews (review_id, run_id, project_id, snapshot_id,
                        idempotency_key, workflow_version, data_mode, status, dispatch_generation)
                   VALUES ($1,$2,'demo',$3,$4,1,'metadata_only',$4,7)""",
                request.review_id if status == "pending_dispatch" else uuid4(),
                request.scan.run_id,
                request.scan.snapshot_id,
                status,
            )
        await pool.execute(
            """INSERT INTO project_review_outbox VALUES ($1,7,now()-interval '10 days')""",
            request.review_id,
        )
        common = dict(
            scan=request.scan,
            coverage_summary=ReviewCoverageSummary(
                outcome="completed", omissions=(), executions=()
            ),
            recommendations=(),
            over_budget_groups=(),
            role_provenance=(),
        )
        legacy_result = ReviewResult(
            review_id=uuid4(), workflow_version=1, verdicts=(), processed_groups=(), **common
        )
        context_result = ReviewResultV2(
            review_id=uuid4(),
            schema_version=2,
            workflow_version=2,
            outcome="completed",
            batches=(),
            recommendation_gaps=(),
            **common,
        )
        results = (legacy_result, context_result)
        previous = {}
        for result, mode in zip(results, ("metadata_only", "approved_excerpts"), strict=True):
            previous[result.review_id] = await pool.fetchval(
                """INSERT INTO project_reviews (review_id, run_id, project_id, snapshot_id,
                        idempotency_key, workflow_version, data_mode, status, finished_at, result)
                   VALUES ($1,$2,'demo',$3,$4,$5,$6,'finished',clock_timestamp(),$7::jsonb)
                   RETURNING result::text""",
                result.review_id,
                request.scan.run_id,
                request.scan.snapshot_id,
                f"finished-{result.workflow_version}",
                result.workflow_version,
                mode,
                result.model_dump_json(),
            )
        before = await pool.fetchval("SELECT clock_timestamp()")
        await asyncio.gather(migrate(dsn), migrate(dsn))
        assert await pool.fetchval(
            "SELECT array_agg(version ORDER BY version) FROM project_run_schema_migrations"
        ) == [1, 2, 3, 4, 5, 6, 7]
        review_store = PostgresReviewStore(pool, 5)
        for result in results:
            assert (
                await pool.fetchval(
                    "SELECT result::text FROM project_reviews WHERE review_id=$1", result.review_id
                )
                == previous[result.review_id]
            )
            saved = await review_store.get_review(result.review_id, frozenset({"demo"}))
            assert saved is not None and saved.result == result
        assert not await pool.fetchval(
            "SELECT EXISTS (SELECT 1 FROM information_schema.columns "
            "WHERE table_name='project_reviews' AND column_name='data_mode')"
        )
        row = await pool.fetchrow("SELECT * FROM project_review_outbox")
        assert (row["review_id"], row["dispatch_generation"], row["publish_count"]) == (
            request.review_id,
            7,
            0,
        )
        assert row["publish_lease_token"] is row["publish_lease_expires_at"] is None
        assert row["dispatch_deadline"] >= before + WINDOW
        assert await pool.fetchval(
            """SELECT attempt_count=1 AND execution_lease_token IS NOT NULL AND
                      execution_lease_expires_at <= now()
               FROM project_reviews WHERE status='running'"""
        )
        claim = await PostgresReviewOutboxStore(pool, lease_duration=LEASE).claim_next()
        assert claim.message.review_id == request.review_id and claim.publish_window > NOW


async def test_lease_constraints_reject_incomplete_pairs(pool, job):
    for statement in (
        "UPDATE project_review_outbox SET publish_lease_token=gen_random_uuid()",
        "UPDATE project_review_outbox SET publish_lease_expires_at=now()",
        "UPDATE project_reviews SET execution_lease_token=gen_random_uuid()",
        "UPDATE project_reviews SET execution_lease_expires_at=now()",
        "UPDATE project_reviews SET status='running'",
        "UPDATE project_reviews SET execution_lease_token=gen_random_uuid(), "
        "execution_lease_expires_at=now()",
    ):
        with pytest.raises(asyncpg.CheckViolationError):
            await pool.execute(statement)


async def test_sender_skips_locked_row_and_competing_senders_get_one_claim(pool, sender, job):
    other = await submission(pool, "other")
    await PostgresReviewStore(pool, 5).submit(other)
    async with pool.acquire() as conn, conn.transaction():
        await conn.execute(
            "SELECT FROM project_review_outbox WHERE review_id=$1 FOR UPDATE", job.review_id
        )
        async with asyncio.timeout(5):
            claim = await sender.claim_next()
            assert claim.message.review_id == other.review_id
            assert await sender.claim_next() is None
    claims = await asyncio.gather(*(sender.claim_next() for _ in range(5)))
    (winner,) = [claim for claim in claims if claim is not None]
    assert winner.message == job and winner.publish_count == 1


@pytest.mark.parametrize("outcome", ["unknown", "rejected", "unroutable"])
async def test_publish_failure_defers_same_generation_and_fences_old_sender(
    pool, sender, job, outcome
):
    original = await sender.claim_next()
    assert await sender.settle(original, outcome, timedelta(seconds=5)) == "retry_scheduled"
    assert await sender.claim_next() is None
    row = await pool.fetchrow("SELECT * FROM project_review_outbox")
    assert row["publish_lease_token"] is row["publish_lease_expires_at"] is None
    assert row["publish_count"] == 1
    await pool.execute("UPDATE project_review_outbox SET available_at=now()")
    current = await sender.claim_next()
    assert current.message == job and current.lease_token != original.lease_token
    assert current.publish_count == 2
    assert await sender.settle(original, "confirmed", NOW) == "stale"
    assert (await stored(pool, job)).status == "pending_dispatch"
    assert await sender.settle(current, "confirmed", NOW) == "confirmed"
    assert (await stored(pool, job)).status == "queued"
    assert await sender.claim_next() is None


async def test_expired_publish_lease_cannot_settle_even_before_takeover(pool, sender, job):
    old = await sender.claim_next()
    await pool.execute("UPDATE project_review_outbox SET publish_lease_expires_at=now()")
    assert await sender.settle(old, "confirmed", NOW) == "stale"
    new = await sender.claim_next()
    assert new.message == job and new.lease_token != old.lease_token
    assert await sender.settle(old, "unknown", NOW) == "stale"
    assert await sender.settle(new, "confirmed", NOW) == "confirmed"


@pytest.mark.parametrize("actor", ["sender", "worker", "dead_letter"])
async def test_expired_delivery_fails_before_execution(pool, sender, worker, job, actor):
    await pool.execute("UPDATE project_review_outbox SET dispatch_deadline=now()")
    claim = await sender.claim_next()
    assert claim.publish_window == NOW and claim.publish_count == 0
    if actor == "sender":
        assert await sender.settle(claim, "expired", NOW) == "failed"
    elif actor == "worker":
        assert await worker.claim(job) == "failed"
        assert await sender.settle(claim, "confirmed", NOW) == "stale"
    else:
        assert await worker.finalize_dead_letter(job) == "failed"
        assert await sender.settle(claim, "confirmed", NOW) == "stale"
    record = await stored(pool, job)
    assert record.status == "failed" and record.error_code == "review_dispatch_failed"
    assert await sender.claim_next() is None
    assert await worker.claim(job) == "failed"


async def test_worker_before_confirm_and_repeat_deliveries_preserve_completed_result(
    pool, sender, worker, job
):
    await pool.execute("UPDATE project_review_outbox SET available_at=now()-interval '2 seconds'")
    publication = await sender.claim_next()
    assert publication.outbox_wait_ms >= 2000
    claims = await asyncio.gather(*(worker.claim(job) for _ in range(5)))
    (owner,) = [claim for claim in claims if isinstance(claim, ReviewExecutionClaim)]
    assert claims.count("busy") == 4 and owner.attempt_count == 1
    assert await pool.fetchval("SELECT count(*) FROM project_review_outbox") == 0
    assert await sender.settle(publication, "confirmed", NOW) == "stale"
    assert await worker.finalize_dead_letter(job) == "busy"
    previous = await pool.fetchval("SELECT execution_lease_expires_at FROM project_reviews")
    assert await worker.renew(job, owner.lease_token) == "renewed"
    assert await pool.fetchval("SELECT execution_lease_expires_at FROM project_reviews") > previous
    result = partial_result_for(owner)
    for wrong in (
        {"review_id": uuid4()},
        {"scan": owner.scan.model_copy(update={"profile_version": 2})},
        {"workflow_version": owner.workflow_version + 1},
        {"workflow_version": True},
        {"schema_version": True},
        {"coverage_summary": {"outcome": "invalid"}},
    ):
        assert (
            await worker.complete(job, owner.lease_token, result.model_copy(update=wrong))
            == "invalid_result"
        )
    assert await worker.complete(job, owner.lease_token, result) == "finished"
    finished = await stored(pool, job)
    assert finished.result == result and finished.finished_at is not None
    assert await worker.claim(job) == await worker.finalize_dead_letter(job) == "finished"
    assert await worker.complete(job, owner.lease_token, result) == "lease_lost"
    assert await worker.fail(job, owner.lease_token, "late_failure") == "lease_lost"
    assert await stored(pool, job) == finished


async def test_claim_and_complete_v2_with_partial_result(pool, worker):
    request = await submission(pool)
    receipt = await PostgresReviewStore(pool, 5, WINDOW).submit(request)
    message = ReviewJobMessage(schema_version=1, review_id=receipt.review_id, dispatch_generation=1)
    claim = await worker.claim(message)
    assert isinstance(claim, ReviewExecutionClaim)
    assert (claim.workflow_version, claim.scan) == (2, request.scan)
    result = partial_result_for(claim)
    assert await worker.complete(message, uuid4(), result) == "lease_lost"
    historical = ReviewResult(
        review_id=message.review_id,
        scan=claim.scan,
        workflow_version=2,
        coverage_summary=result.coverage_summary,
        verdicts=(),
        recommendations=(),
        processed_groups=(),
        over_budget_groups=(),
        role_provenance=(),
    )
    assert await worker.complete(message, claim.lease_token, historical) == "invalid_result"
    before = await stored(pool, message)
    for wrong in (
        {"review_id": uuid4()},
        {"scan": claim.scan.model_copy(update={"profile_version": 2})},
        {"workflow_version": 2.0},
        {"outcome": "completed"},
    ):
        assert (
            await worker.complete(message, claim.lease_token, result.model_copy(update=wrong))
            == "invalid_result"
        )
    assert await stored(pool, message) == before

    await expire_execution(pool, message)
    assert await worker.complete(message, claim.lease_token, result) == "lease_lost"
    assert await stored(pool, message) == before
    renewed_claim = await worker.claim(message)
    assert isinstance(renewed_claim, ReviewExecutionClaim) and renewed_claim.attempt_count == 2
    assert await worker.complete(message, renewed_claim.lease_token, result) == "finished"

    finished = await stored(pool, message)
    assert finished.status == "finished" and finished.finished_at is not None
    assert isinstance(finished.result, ReviewResultV2)
    assert finished.result == result and finished.result.outcome == "partial"
    assessed, unprocessed = finished.result.batches[0].assessments
    assert isinstance(assessed, AssessedFinding) and assessed.verdict == "unsupported"
    assert isinstance(unprocessed, UnprocessedFinding)
    assert unprocessed.reason == "review_deadline_exhausted"
    assert await worker.claim(message) == "finished"


async def test_expired_execution_fences_all_writes_and_allows_budgeted_takeover(
    pool, worker, sender, job
):
    assert await sender.settle(await sender.claim_next(), "confirmed", NOW) == "confirmed"
    first = await worker.claim(job)
    await expire_execution(pool, job)
    result = partial_result_for(first)
    assert await worker.renew(job, first.lease_token) == "lease_lost"
    assert await worker.complete(job, first.lease_token, result) == "lease_lost"
    assert await worker.fail(job, first.lease_token, "late_failure") == "lease_lost"
    assert await worker.schedule_retry(job, first.lease_token, "timeout", NOW) == "lease_lost"
    second = await worker.claim(job)
    assert first.message == second.message == job
    assert second.attempt_count == 2 and second.lease_token != first.lease_token
    assert await worker.complete(job, first.lease_token, result) == "lease_lost"
    await expire_execution(pool, job)
    assert await worker.claim(job) == "failed"
    assert (await stored(pool, job)).error_code == "review_attempts_exhausted"
    assert await sender.claim_next() is None


async def test_retry_insert_failure_rolls_back_then_new_generation_fences_old_delivery(
    pool, sender, worker, job
):
    publication = await sender.claim_next()
    first = await worker.claim(job)
    await pool.execute(
        "ALTER TABLE project_review_outbox ADD CONSTRAINT only_first CHECK (dispatch_generation=1)"
    )
    with pytest.raises(ReviewStoreError, match=r"^review_storage_error$"):
        await worker.schedule_retry(job, first.lease_token, "timeout", NOW)
    unchanged = await stored(pool, job)
    assert (unchanged.status, unchanged.dispatch_generation) == ("running", 1)
    assert await worker.renew(job, first.lease_token) == "renewed"
    assert await sender.claim_next() is None
    await pool.execute("ALTER TABLE project_review_outbox DROP CONSTRAINT only_first")
    assert (
        await worker.schedule_retry(job, first.lease_token, "timeout", timedelta(seconds=10))
        == "retry_scheduled"
    )
    assert await sender.claim_next() is None
    row = await pool.fetchrow("SELECT * FROM project_review_outbox")
    assert (
        row["dispatch_generation"] == 2 and row["dispatch_deadline"] - row["available_at"] == WINDOW
    )
    assert await sender.settle(publication, "confirmed", NOW) == "stale"
    assert await worker.claim(job) == await worker.finalize_dead_letter(job) == "superseded"
    await pool.execute("UPDATE project_review_outbox SET available_at=now()")
    next_job = (await sender.claim_next()).message
    second = await worker.claim(next_job)
    assert (next_job.dispatch_generation, second.attempt_count) == (
        job.dispatch_generation + 1,
        first.attempt_count + 1,
    )
    assert (
        await worker.complete(job, second.lease_token, partial_result_for(second)) == "lease_lost"
    )
    assert (
        await worker.schedule_retry(next_job, second.lease_token, "review_timeout", NOW) == "failed"
    )
    assert (await stored(pool, job)).error_code == "review_timeout"
    assert await sender.claim_next() is None


@pytest.mark.parametrize("start", [True, False])
async def test_dead_letter_persists_safe_terminal_state_before_ack(pool, worker, job, start):
    for invalid in ({"review_id": uuid4()}, {"dispatch_generation": 2}):
        message = job.model_copy(update=invalid)
        assert (
            await worker.claim(message)
            == await worker.finalize_dead_letter(message)
            == "invalid_delivery"
        )
    if start:
        await worker.claim(job)
        assert await worker.finalize_dead_letter(job) == "busy"
        await expire_execution(pool, job)
    assert await worker.finalize_dead_letter(job) == "failed"
    failed = await stored(pool, job)
    assert failed.status == "failed" and failed.error_code == "review_dead_letter"
    assert await pool.fetchval("SELECT count(*) FROM project_review_outbox") == 0
    assert await worker.finalize_dead_letter(job) == "failed"
    assert await stored(pool, job) == failed


async def test_owner_failure_is_durable_and_repeated_delivery_is_harmless(pool, worker, job):
    claim = await worker.claim(job)
    assert await worker.fail(job, claim.lease_token, "review_report_unavailable") == "failed"
    assert await worker.claim(job) == "failed"
    assert (await stored(pool, job)).error_code == "review_report_unavailable"
