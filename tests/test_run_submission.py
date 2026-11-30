from datetime import timedelta
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import asyncpg
import pytest
from pydantic import ValidationError

from agenticsec.project_runs.jobs import WorkerPool
from agenticsec.project_runs.planning import RunPlan
from agenticsec.project_runs.port import RunStoreError
from agenticsec.project_runs.postgres_submission import PostgresRunSubmissionStore
from agenticsec.project_runs.submission import (
    IdempotencyConflictError,
    RunSubmission,
    RunSubmissionStore,
    SubmissionReceipt,
)


@pytest.fixture
def submission():
    plan = RunPlan(
        run_id=uuid4(),
        project_id="project",
        snapshot_id="a" * 64,
        profile_id="pilot",
        profile_version=1,
        jobs=(),
        omissions=(),
    )
    return RunSubmission(
        plan=plan, ci_run_id="ci-123", idempotency_key="key", request_hash="b" * 64
    )


@pytest.mark.parametrize(
    "field,value", [("idempotency_key", ""), ("ci_run_id", ""), ("request_hash", "bad")]
)
def test_submission_validates_request_identity(submission, field, value):
    fields = submission.model_dump()
    fields[field] = value
    with pytest.raises(ValidationError) as error:
        RunSubmission.model_validate(fields)
    assert error.value.errors()[0]["loc"] == (field,)


@pytest.fixture
def adapter():
    pool = MagicMock()
    conn = pool.acquire.return_value.__aenter__.return_value
    conn.transaction = MagicMock()
    store: RunSubmissionStore = PostgresRunSubmissionStore(pool, {}, timedelta(seconds=30))
    return store, conn


async def test_empty_submission_returns_plan_identity_without_children(submission, adapter):
    store, conn = adapter
    conn.fetchval = AsyncMock(return_value=submission.plan.run_id)
    assert await store.submit(submission) == SubmissionReceipt(
        run_id=submission.plan.run_id, replayed=False, initial_status="finished"
    )
    conn.executemany.assert_not_called()


async def test_replay_uses_stored_identity_and_hash(submission, adapter):
    store, conn = adapter
    stored = uuid4()
    conn.fetchval = AsyncMock(return_value=None)
    conn.fetchrow = AsyncMock(
        return_value={"id": stored, "request_hash": submission.request_hash, "has_jobs": True}
    )
    assert await store.submit(submission) == SubmissionReceipt(run_id=stored, replayed=True)
    conn.fetchrow.return_value["request_hash"] = "c" * 64
    with pytest.raises(IdempotencyConflictError):
        await store.submit(submission)
    conn.fetchrow.return_value = None
    with pytest.raises(RunStoreError, match="project_run_id_collision"):
        await store.submit(submission)


async def test_storage_failure_preserves_no_driver_details(submission, adapter):
    store, conn = adapter
    conn.fetchval = AsyncMock(side_effect=asyncpg.PostgresError("private"))
    with pytest.raises(RunStoreError, match="storage_error") as error:
        await store.submit(submission)
    assert "private" not in str(error.value)


@pytest.mark.parametrize("limits,seconds", [({WorkerPool.code: -1}, 1), ({}, 0)])
def test_store_requires_nonnegative_capacity_and_positive_dispatch_window(limits, seconds):
    with pytest.raises(ValueError):
        PostgresRunSubmissionStore(MagicMock(), limits, timedelta(seconds=seconds))
