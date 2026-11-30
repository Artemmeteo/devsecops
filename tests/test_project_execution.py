from datetime import timedelta
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID

import pytest
from pydantic import ValidationError

from agenticsec.application.ports.project_execution import ClaimedExecution, ExecutionStore
from agenticsec.project_runs.jobs import AnalyzerJob, CheckKind, WorkerPool
from agenticsec.project_runs.port import RunStoreError
from agenticsec.project_runs.postgres_execution import PostgresExecutionStore
from agenticsec.project_runs.results import AnalyzerResult, Coverage
from agenticsec.project_runs.targets import SourceTreeTarget, target_id


@pytest.fixture
def claim():
    target = SourceTreeTarget(root="src")
    job = AnalyzerJob(
        project_id="project",
        run_id=UUID(int=1),
        execution_id=UUID(int=2),
        snapshot_id="a" * 64,
        profile_id="pilot",
        profile_version=1,
        step_key="scan",
        analyzer_key="scanner",
        check_kind=CheckKind.sast,
        worker_pool=WorkerPool.code,
        target=target,
        target_id=target_id(target),
        timeout_seconds=30,
    )
    return ClaimedExecution(
        job=job, attempt_id=UUID(int=3), result_id=UUID(int=4), lease_token=UUID(int=5)
    )


@pytest.fixture
def result(claim):
    job = claim.job
    return AnalyzerResult(
        execution_id=job.execution_id,
        snapshot_id=job.snapshot_id,
        run_id=job.run_id,
        attempt_id=claim.attempt_id,
        result_id=claim.result_id,
        analyzer_key=job.analyzer_key,
        target=job.target,
        target_id=job.target_id,
        outcome="completed",
        coverage=Coverage(unit="file", expected=2, checked=2, failed=0, skipped=0),
    )


@pytest.fixture
def adapter():
    pool = MagicMock()
    conn = pool.acquire.return_value.__aenter__.return_value
    conn.transaction = MagicMock()
    store: ExecutionStore = PostgresExecutionStore(
        pool,
        max_attempts=2,
        lease_duration=timedelta(seconds=30),
        dispatch_timeout=timedelta(minutes=1),
    )
    return store, conn


@pytest.fixture
def state(claim):
    return dict(
        job=claim.job.model_dump_json(),
        status="running",
        attempt_count=1,
        dispatch_generation=1,
        lease_token=claim.lease_token,
        lease_active=True,
    )


@pytest.fixture
def attempt(claim):
    return dict(attempt_id=claim.attempt_id, result_id=claim.result_id)


@pytest.mark.parametrize(
    "fields",
    [
        {"run_id": UUID(int=99)},
        {"execution_id": UUID(int=99)},
        {"attempt_id": UUID(int=99)},
        {"result_id": UUID(int=99)},
        {"snapshot_id": "b" * 64},
        {"analyzer_key": "other"},
        {
            "target": SourceTreeTarget(root="tests"),
            "target_id": target_id(SourceTreeTarget(root="tests")),
        },
        {"outcome": "partial"},
    ],
)
async def test_rejects_foreign_or_invalid_result_before_persisting(
    adapter, state, attempt, claim, result, fields
):
    store, conn = adapter
    conn.fetchrow = AsyncMock(side_effect=[state, attempt])
    invalid = result.model_copy(update=fields)
    assert (
        await store.complete(claim.job.execution_id, claim.lease_token, invalid) == "invalid_result"
    )
    conn.fetchval.assert_not_called()
    conn.execute.assert_not_called()


@pytest.mark.parametrize(
    "generation,pool,status,live,expected",
    [
        (False, WorkerPool.code, "queued", False, "invalid_delivery"),
        (3, WorkerPool.code, "queued", False, "invalid_delivery"),
        (2, WorkerPool.secret, "queued", False, "invalid_delivery"),
        (1, WorkerPool.code, "queued", False, "superseded"),
        (2, WorkerPool.code, "running", True, "busy"),
        (2, WorkerPool.code, "finished", False, "finished"),
    ],
)
async def test_delivery_decisions_leave_storage_untouched(
    adapter, state, claim, generation, pool, status, live, expected
):
    store, conn = adapter
    conn.fetchrow = AsyncMock(
        return_value=state | dict(status=status, lease_active=live, dispatch_generation=2)
    )
    assert await store.claim(claim.job.execution_id, generation, pool) == expected
    assert await store.finalize_dead_letter(claim.job.execution_id, generation, pool) == expected
    conn.execute.assert_not_called()
    conn.fetchval.assert_not_called()


async def test_dead_letter_records_typed_failure_using_reserved_attempt_identity(
    adapter, state, attempt, claim
):
    store, conn = adapter
    conn.fetchrow = AsyncMock(
        side_effect=[
            state
            | dict(
                status="pending_dispatch", lease_active=False, lease_token=None, attempt_count=0
            ),
            attempt,
        ]
    )
    assert (
        await store.finalize_dead_letter(claim.job.execution_id, 1, WorkerPool.code) == "finished"
    )
    saved = AnalyzerResult.model_validate_json(conn.fetchval.await_args.args[-1])
    assert saved.outcome == "failed" and saved.reason_code == "dead_letter"
    assert (saved.result_id, saved.attempt_id, saved.target) == (
        claim.result_id,
        claim.attempt_id,
        claim.job.target,
    )
    assert saved.coverage.expected is None and saved.coverage.checked == 0


async def test_claim_returns_reserved_ids_and_job(adapter, state, attempt, claim):
    store, conn = adapter
    conn.fetchrow = AsyncMock(
        side_effect=[
            state | dict(status="queued", lease_active=False, lease_token=None, attempt_count=0),
            attempt,
        ]
    )
    accepted = await store.claim(claim.job.execution_id, 1, WorkerPool.code)
    assert isinstance(accepted, ClaimedExecution)
    assert (accepted.job, accepted.attempt_id, accepted.result_id) == (
        claim.job,
        claim.attempt_id,
        claim.result_id,
    )


async def test_expired_token_cannot_write_before_redelivery(adapter, state, claim, result):
    store, conn = adapter
    conn.fetchrow = AsyncMock(return_value=state | {"lease_active": False})
    eid = claim.job.execution_id
    assert await store.complete(eid, claim.lease_token, result) == "lease_lost"
    assert await store.renew(eid, claim.lease_token) == "lease_lost"
    assert (
        await store.schedule_retry(eid, claim.lease_token, "timeout", timedelta(0)) == "lease_lost"
    )
    conn.execute.assert_not_called()
    conn.fetchval.assert_not_called()


@pytest.mark.parametrize("count,expected", [(1, "retry_scheduled"), (2, "finished")])
async def test_retry_preserves_failed_attempt_and_obeys_total_budget(
    adapter, state, claim, attempt, count, expected
):
    store, conn = adapter
    conn.fetchrow = AsyncMock(side_effect=[state | {"attempt_count": count}, attempt])
    assert (
        await store.schedule_retry(
            claim.job.execution_id, claim.lease_token, "timeout", timedelta(seconds=1)
        )
        == expected
    )
    failure = AnalyzerResult.model_validate_json(conn.fetchval.await_args.args[-1])
    assert (failure.attempt_id, failure.outcome, failure.reason_code) == (
        claim.attempt_id,
        "failed",
        "timeout",
    )


async def test_inconsistent_attempt_history_fails_without_finalizing(
    adapter, state, attempt, claim, result
):
    store, conn = adapter
    conn.fetchrow = AsyncMock(side_effect=[state, None, state, attempt])
    with pytest.raises(RunStoreError, match="execution_attempt_missing"):
        await store.complete(claim.job.execution_id, claim.lease_token, result)
    conn.fetchval = AsyncMock(return_value=None)
    with pytest.raises(RunStoreError, match="execution_attempt_closed"):
        await store.complete(claim.job.execution_id, claim.lease_token, result)
    conn.execute.assert_not_called()


async def test_failure_reason_is_safe_and_backoff_is_nonnegative(adapter, claim):
    store, conn = adapter
    eid = claim.job.execution_id
    with pytest.raises(ValidationError) as error:
        await store.schedule_retry(eid, claim.lease_token, "unsafe private detail", timedelta(0))
    assert "private" not in str(error.value)
    with pytest.raises(ValidationError) as error:
        await store.finalize_dead_letter(eid, 1, WorkerPool.code, "unsafe private detail")
    assert "private" not in str(error.value)
    with pytest.raises(ValueError, match="negative_retry_delay"):
        await store.schedule_retry(eid, claim.lease_token, "timeout", timedelta(seconds=-1))
    conn.fetchrow.assert_not_called()
