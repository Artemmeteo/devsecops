import json
from collections import Counter
from collections.abc import Mapping
from datetime import timedelta
from typing import Annotated

import asyncpg
from pydantic import Field, TypeAdapter

from agenticsec.project_inputs.models import Digest

from .jobs import AnalyzerJob, WorkerPool
from .port import RunStoreError
from .postgres import _database_errors
from .submission import (
    IdempotencyConflictError,
    RunAdmissionFullError,
    RunSubmission,
    SubmissionReceipt,
)

_POOL_LIMITS = TypeAdapter(dict[WorkerPool, Annotated[int, Field(strict=True, ge=0)]])
_POOL_LOCK_NAMESPACE = 0x52554E53

_INSERT_RUN = """
INSERT INTO project_runs (id, project_id, snapshot_id, profile_id, profile_version, ci_run_id,
                          idempotency_key, request_hash, accepted_at, omissions)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, clock_timestamp(), $9::jsonb)
ON CONFLICT DO NOTHING
RETURNING id
"""

_INSERT_JOB = """
WITH execution AS (
    INSERT INTO analyzer_executions (id, run_id, analyzer_key, step_key, target_id, worker_pool,
                                     plan_order, job, status, dispatch_generation)
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, 'pending_dispatch', 1)
    RETURNING id, dispatch_generation, worker_pool
)
INSERT INTO project_scan_outbox (execution_id, dispatch_generation, worker_pool,
                                 available_at, dispatch_deadline)
SELECT id, dispatch_generation, worker_pool, statement_timestamp(),
       statement_timestamp() + $9::interval
FROM execution
"""


class PostgresRunSubmissionStore:
    """Pool limits apply across projects. Unconfigured pools have zero capacity."""

    def __init__(
        self,
        pool: asyncpg.Pool,
        pool_limits: Mapping[WorkerPool, int],
        dispatch_timeout: timedelta,
    ) -> None:
        if dispatch_timeout <= timedelta(0):
            raise ValueError("invalid_dispatch_timeout")
        self._pool = pool
        self._pool_limits = _POOL_LIMITS.validate_python(pool_limits)
        self._dispatch_timeout = dispatch_timeout

    async def find_submission(
        self, project_id: str, idempotency_key: str, request_hash: Digest
    ) -> SubmissionReceipt | None:
        with _database_errors():
            async with self._pool.acquire() as conn:
                return await _read_receipt(conn, project_id, idempotency_key, request_hash)

    async def submit(self, submission: RunSubmission) -> SubmissionReceipt:
        plan = submission.plan
        with _database_errors():
            async with self._pool.acquire() as conn, conn.transaction(isolation="read_committed"):
                run_id = await conn.fetchval(
                    _INSERT_RUN,
                    plan.run_id,
                    plan.project_id,
                    plan.snapshot_id,
                    plan.profile_id,
                    plan.profile_version,
                    submission.ci_run_id,
                    submission.idempotency_key,
                    submission.request_hash,
                    json.dumps([item.model_dump(mode="json") for item in plan.omissions]),
                )
                if run_id is None:
                    # A conflicting insert has committed. Read it in a fresh statement snapshot.
                    previous = await _read_receipt(
                        conn, plan.project_id, submission.idempotency_key, submission.request_hash
                    )
                    if previous is None:
                        raise RunStoreError("project_run_id_collision")
                    return previous

                if plan.jobs:
                    await self._check_capacity(conn, plan.jobs)
                    await conn.executemany(
                        _INSERT_JOB,
                        (
                            (
                                job.execution_id,
                                run_id,
                                job.analyzer_key,
                                job.step_key,
                                job.target_id,
                                job.worker_pool,
                                order,
                                job.model_dump_json(),
                                self._dispatch_timeout,
                            )
                            for order, job in enumerate(plan.jobs)
                        ),
                    )
                return SubmissionReceipt(
                    run_id=run_id,
                    replayed=False,
                    initial_status="pending_dispatch" if plan.jobs else "finished",
                )

    async def _check_capacity(
        self, conn: asyncpg.Connection, jobs: tuple[AnalyzerJob, ...]
    ) -> None:
        required = Counter(job.worker_pool for job in jobs)
        # Every submitter locks shared pools in the same order until commit. Count after
        # acquiring each lock so READ COMMITTED sees the preceding submitter's executions.
        for pool in sorted(required):
            await conn.execute(
                "SELECT pg_advisory_xact_lock($1::integer, hashtext($2))",
                _POOL_LOCK_NAMESPACE,
                pool,
            )
            unfinished = await conn.fetchval(
                """SELECT count(*) FROM analyzer_executions WHERE worker_pool=$1
                   AND status IN ('pending_dispatch', 'queued', 'running')""",
                pool,
            )
            if unfinished + required[pool] > self._pool_limits.get(pool, 0):
                raise RunAdmissionFullError("run_admission_full")


async def _read_receipt(
    conn: asyncpg.Connection, project_id: str, idempotency_key: str, request_hash: Digest
) -> SubmissionReceipt | None:
    row = await conn.fetchrow(
        """SELECT r.id, r.request_hash, EXISTS (
               SELECT 1 FROM analyzer_executions e WHERE e.run_id=r.id AND e.step_key IS NOT NULL
           ) AS has_jobs
           FROM project_runs r WHERE r.project_id=$1 AND r.idempotency_key=$2""",
        project_id,
        idempotency_key,
    )
    if row is None:
        return None
    if row["request_hash"] != request_hash:
        raise IdempotencyConflictError("idempotency_conflict")
    return SubmissionReceipt(
        run_id=row["id"],
        replayed=True,
        initial_status="pending_dispatch" if row["has_jobs"] else "finished",
    )
