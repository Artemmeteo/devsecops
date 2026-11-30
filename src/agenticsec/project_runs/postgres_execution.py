from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Literal
from uuid import UUID, uuid4

import asyncpg
from pydantic import ConfigDict, Json, TypeAdapter, ValidationError

from agenticsec.application.ports.project_execution import (
    ClaimedExecution,
    ClaimResult,
    CompleteResult,
    DeliveryFailure,
    DeliveryOutcome,
    RenewResult,
    RetryResult,
)

from .jobs import AnalyzerJob, WorkerPool
from .models import ErrorCode, RunModel
from .port import RunStoreError
from .postgres import _database_errors
from .results import AnalyzerResult, failed_result, matches_job

_REASON = TypeAdapter(ErrorCode, config=ConfigDict(hide_input_in_errors=True))
_DELIVERY_FAILURE = TypeAdapter(DeliveryFailure, config=ConfigDict(hide_input_in_errors=True))


class _Attempt(RunModel):
    attempt_id: UUID
    result_id: UUID


class _Execution(RunModel):
    job: Json[AnalyzerJob]
    status: Literal["pending_dispatch", "queued", "running", "finished"]
    dispatch_generation: int
    attempt_count: int
    lease_token: UUID | None
    lease_active: bool

    def owns_lease(self, token: UUID) -> bool:
        return self.lease_active and self.lease_token == token


def _check_delivery(
    state: _Execution | None, generation: int, pool: WorkerPool
) -> DeliveryOutcome | _Execution:
    if state is None or state.job.worker_pool != pool or type(generation) is not int:
        return "invalid_delivery"
    if not 1 <= generation <= state.dispatch_generation:
        return "invalid_delivery"
    if generation < state.dispatch_generation:
        return "superseded"
    if state.status == "finished":
        return "finished"
    if state.lease_active:
        return "busy"
    return state


async def _allocate(conn: asyncpg.Connection, state: _Execution) -> _Attempt:
    row = await conn.fetchrow(
        """WITH allocated AS (
               UPDATE analyzer_executions SET attempt_count=attempt_count+1
               WHERE id=$1 RETURNING attempt_count
           )
           INSERT INTO analyzer_attempts (id, execution_id, number)
           SELECT gen_random_uuid(), $1, attempt_count FROM allocated
           RETURNING id AS attempt_id, result_id""",
        state.job.execution_id,
    )
    return _Attempt.model_validate(dict(row))


async def _latest(conn: asyncpg.Connection, state: _Execution) -> _Attempt:
    row = await conn.fetchrow(
        """SELECT id AS attempt_id, result_id FROM analyzer_attempts
           WHERE execution_id=$1 AND number=$2""",
        state.job.execution_id,
        state.attempt_count,
    )
    if row is None:
        raise RunStoreError("execution_attempt_missing")
    return _Attempt.model_validate(dict(row))


async def _record(conn: asyncpg.Connection, result: AnalyzerResult) -> None:
    failed = result.outcome == "failed"
    updated = await conn.fetchval(
        """UPDATE analyzer_attempts SET status=$2, error_code=$3, result=$4,
                  finished_at=clock_timestamp() WHERE id=$1 AND status='running' RETURNING id""",
        result.attempt_id,
        "failed" if failed else "succeeded",
        result.reason_code if failed else None,
        result.model_dump_json(),
    )
    if updated is None:
        raise RunStoreError("execution_attempt_closed")


async def _close_outbox(conn: asyncpg.Connection, execution_id: UUID) -> None:
    # A worker can beat the publisher confirm. Keep the token for its matching settle.
    await conn.execute(
        """UPDATE project_scan_outbox SET closed_at=clock_timestamp()
           WHERE execution_id=$1 AND closed_at IS NULL""",
        execution_id,
    )


async def _finish(conn: asyncpg.Connection, state: _Execution, attempt: _Attempt) -> None:
    await conn.execute(
        """UPDATE analyzer_executions SET status='finished', final_attempt_id=$2, lease_token=NULL,
                  lease_expires_at=NULL WHERE id=$1""",
        state.job.execution_id,
        attempt.attempt_id,
    )
    await _close_outbox(conn, state.job.execution_id)


async def lock_execution(conn: asyncpg.Connection, execution_id: UUID) -> _Execution | None:
    # Observe the lease clock only after any competing transaction releases the row.
    row = await conn.fetchrow(
        """WITH locked AS MATERIALIZED (
               SELECT job, status, dispatch_generation, attempt_count, lease_token,
                      lease_expires_at FROM analyzer_executions
               WHERE id=$1 AND step_key IS NOT NULL FOR UPDATE
           )
           SELECT job, status, dispatch_generation, attempt_count, lease_token,
                  coalesce(lease_expires_at > clock_timestamp(), false) AS lease_active
           FROM locked""",
        execution_id,
    )
    return _Execution.model_validate(dict(row)) if row is not None else None


async def finish_delivery_failure(
    conn: asyncpg.Connection, state: _Execution, reason: ErrorCode, max_attempts: int
) -> None:
    if state.status == "running":
        attempt = await _latest(conn, state)
    elif state.attempt_count >= max_attempts:
        # A reduced budget can meet a pending retry. Its last failure is already durable.
        await _finish(conn, state, await _latest(conn, state))
        return
    else:
        attempt = await _allocate(conn, state)
    await _record(conn, failed_result(state.job, attempt.attempt_id, attempt.result_id, reason))
    await _finish(conn, state, attempt)


class PostgresExecutionStore:
    def __init__(
        self,
        pool: asyncpg.Pool,
        *,
        max_attempts: int,
        lease_duration: timedelta,
        dispatch_timeout: timedelta,
    ) -> None:
        if type(max_attempts) is not int or max_attempts < 1:
            raise ValueError("invalid_attempt_budget")
        if min(lease_duration, dispatch_timeout) <= timedelta(0):
            raise ValueError("invalid_execution_timeout")
        self._pool = pool
        self._max_attempts = max_attempts
        self._lease_duration = lease_duration
        self._dispatch_timeout = dispatch_timeout

    @asynccontextmanager
    async def _locked(
        self, execution_id: UUID
    ) -> AsyncIterator[tuple[asyncpg.Connection, _Execution | None]]:
        with _database_errors():
            async with self._pool.acquire() as conn, conn.transaction(isolation="read_committed"):
                yield conn, await lock_execution(conn, execution_id)

    async def claim(
        self, execution_id: UUID, dispatch_generation: int, worker_pool: WorkerPool
    ) -> ClaimResult:
        async with self._locked(execution_id) as (conn, locked):
            state = _check_delivery(locked, dispatch_generation, worker_pool)
            if isinstance(state, str):
                return state
            if state.attempt_count >= self._max_attempts:
                await finish_delivery_failure(conn, state, "attempts_exhausted", self._max_attempts)
                return "finished"
            if state.status == "running":
                expired = await _latest(conn, state)
                await _record(
                    conn,
                    failed_result(
                        state.job, expired.attempt_id, expired.result_id, "lease_expired"
                    ),
                )
            attempt = await _allocate(conn, state)
            token = uuid4()
            await _close_outbox(conn, execution_id)
            await conn.execute(
                """UPDATE analyzer_executions SET status='running', lease_token=$2,
                          lease_expires_at=clock_timestamp()+$3::interval WHERE id=$1""",
                execution_id,
                token,
                self._lease_duration,
            )
            return ClaimedExecution(
                job=state.job,
                attempt_id=attempt.attempt_id,
                result_id=attempt.result_id,
                lease_token=token,
            )

    async def renew(self, execution_id: UUID, lease_token: UUID) -> RenewResult:
        async with self._locked(execution_id) as (conn, state):
            if state is None or not state.owns_lease(lease_token):
                return "lease_lost"
            await conn.execute(
                """UPDATE analyzer_executions SET lease_expires_at=clock_timestamp()+$2::interval
                   WHERE id=$1""",
                execution_id,
                self._lease_duration,
            )
            return "renewed"

    async def complete(
        self, execution_id: UUID, lease_token: UUID, result: AnalyzerResult
    ) -> CompleteResult:
        async with self._locked(execution_id) as (conn, state):
            if state is None or not state.owns_lease(lease_token):
                return "lease_lost"
            try:
                result = AnalyzerResult.model_validate(result.model_dump(warnings=False))
            except ValidationError:
                return "invalid_result"
            attempt = await _latest(conn, state)
            if not matches_job(result, state.job, attempt.attempt_id, attempt.result_id):
                return "invalid_result"
            await _record(conn, result)
            await _finish(conn, state, attempt)
            return "finished"

    async def schedule_retry(
        self, execution_id: UUID, lease_token: UUID, reason_code: ErrorCode, delay: timedelta
    ) -> RetryResult:
        reason = _REASON.validate_python(reason_code)
        if delay < timedelta(0):
            raise ValueError("negative_retry_delay")
        async with self._locked(execution_id) as (conn, state):
            if state is None or not state.owns_lease(lease_token):
                return "lease_lost"
            attempt = await _latest(conn, state)
            await _record(
                conn, failed_result(state.job, attempt.attempt_id, attempt.result_id, reason)
            )
            if state.attempt_count >= self._max_attempts:
                await _finish(conn, state, attempt)
                return "finished"
            await _close_outbox(conn, execution_id)
            await conn.execute(
                """WITH retry AS (
                       UPDATE analyzer_executions SET status='pending_dispatch',
                           dispatch_generation=dispatch_generation+1, lease_token=NULL,
                           lease_expires_at=NULL WHERE id=$1
                       RETURNING dispatch_generation, worker_pool
                   )
                   INSERT INTO project_scan_outbox (execution_id, dispatch_generation, worker_pool,
                                                    available_at, dispatch_deadline)
                   SELECT $1, dispatch_generation, worker_pool, statement_timestamp()+$2::interval,
                          statement_timestamp()+$2::interval+$3::interval FROM retry""",
                execution_id,
                delay,
                self._dispatch_timeout,
            )
            return "retry_scheduled"

    async def finalize_dead_letter(
        self,
        execution_id: UUID,
        dispatch_generation: int,
        worker_pool: WorkerPool,
        reason_code: DeliveryFailure = "dead_letter",
    ) -> DeliveryOutcome:
        reason = _DELIVERY_FAILURE.validate_python(reason_code)
        async with self._locked(execution_id) as (conn, locked):
            state = _check_delivery(locked, dispatch_generation, worker_pool)
            if isinstance(state, str):
                return state
            await finish_delivery_failure(conn, state, reason, self._max_attempts)
            return "finished"
