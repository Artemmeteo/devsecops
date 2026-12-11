"""Transactional dispatch and execution of metadata-only review jobs."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import TypeGuard
from uuid import UUID, uuid4

import asyncpg
from pydantic import ConfigDict, TypeAdapter, ValidationError

from agenticsec.application.ports.project_review import (
    ReviewClaimResult,
    ReviewCompleteResult,
    ReviewDeliveryOutcome,
    ReviewDispatchOutcome,
    ReviewExecutionClaim,
    ReviewFailResult,
    ReviewJobMessage,
    ReviewOutboxClaim,
    ReviewRenewResult,
    ReviewRetryResult,
    ReviewSettleResult,
)
from project_review.models import ErrorCode, ReviewResult

from .postgres import _scan_ref, _storage_errors

_REASON = TypeAdapter(ErrorCode, config=ConfigDict(strict=True, hide_input_in_errors=True))
_CLAIM_OUTBOX = """
WITH ready AS (
    SELECT o.review_id, o.dispatch_generation FROM project_review_outbox o
    JOIN project_reviews r USING (review_id, dispatch_generation)
    WHERE r.status IN ('pending_dispatch', 'queued') AND available_at <= statement_timestamp()
      AND (publish_lease_token IS NULL OR publish_lease_expires_at <= clock_timestamp())
    ORDER BY available_at, review_id, dispatch_generation
    LIMIT 1 FOR UPDATE OF o SKIP LOCKED
)
UPDATE project_review_outbox o SET publish_lease_token=gen_random_uuid(),
    publish_lease_expires_at=clock_timestamp()+$1::interval,
    publish_count=publish_count + (dispatch_deadline > clock_timestamp())::integer
FROM ready WHERE (o.review_id, o.dispatch_generation)=(ready.review_id, ready.dispatch_generation)
RETURNING o.review_id, o.dispatch_generation, o.publish_lease_token, o.publish_count,
          floor(greatest(0, extract(epoch FROM clock_timestamp() - o.available_at) * 1000))::bigint
              AS outbox_wait_ms,
          greatest(interval '0', least(o.dispatch_deadline, o.publish_lease_expires_at)
                                 - clock_timestamp()) AS publish_window
"""


@asynccontextmanager
async def _locked_review(
    pool: asyncpg.Pool, review_id: UUID
) -> AsyncIterator[tuple[asyncpg.Connection, asyncpg.Record | None]]:
    # All transactions touching both tables acquire this row before touching the outbox.
    with _storage_errors():
        async with pool.acquire() as conn, conn.transaction(isolation="read_committed"):
            row = await conn.fetchrow(
                """WITH locked AS MATERIALIZED (
                       SELECT run_id, project_id, snapshot_id, workflow_version, data_mode, status,
                              dispatch_generation, attempt_count, execution_lease_token,
                              execution_lease_expires_at FROM project_reviews
                       WHERE review_id=$1 FOR UPDATE
                   )
                   SELECT v.*, r.project_id AS run_project, r.snapshot_id AS run_snapshot,
                          r.profile_id, r.profile_version,
                          v.execution_lease_expires_at > clock_timestamp() AS lease_active
                   FROM locked v JOIN project_runs r ON r.id=v.run_id""",
                review_id,
            )
            yield conn, row


async def _remove_outbox(conn: asyncpg.Connection, message: ReviewJobMessage) -> bool:
    expired = await conn.fetchval(
        """DELETE FROM project_review_outbox WHERE review_id=$1 AND dispatch_generation=$2
           RETURNING dispatch_deadline <= clock_timestamp()""",
        message.review_id,
        message.dispatch_generation,
    )
    return expired is True


async def _mark_failed(conn: asyncpg.Connection, review_id: UUID, reason: ErrorCode) -> None:
    await conn.execute(
        """UPDATE project_reviews SET status='failed', finished_at=clock_timestamp(), error_code=$2,
                  execution_lease_token=NULL, execution_lease_expires_at=NULL WHERE review_id=$1""",
        review_id,
        reason,
    )


class PostgresReviewOutboxStore:
    def __init__(self, pool: asyncpg.Pool, *, lease_duration: timedelta) -> None:
        if lease_duration <= timedelta(0):
            raise ValueError("invalid_outbox_lease")
        self._pool = pool
        self._lease_duration = lease_duration

    async def claim_next(self) -> ReviewOutboxClaim | None:
        # Only the outbox is locked. The statement commits before the caller can publish.
        with _storage_errors():
            row = await self._pool.fetchrow(_CLAIM_OUTBOX, self._lease_duration)
            if row is None:
                return None
            return ReviewOutboxClaim(
                message=ReviewJobMessage(
                    schema_version=1,
                    review_id=row["review_id"],
                    dispatch_generation=row["dispatch_generation"],
                ),
                lease_token=row["publish_lease_token"],
                outbox_wait_ms=row["outbox_wait_ms"],
                publish_count=row["publish_count"],
                publish_window=row["publish_window"],
            )

    async def settle(
        self, claim: ReviewOutboxClaim, outcome: ReviewDispatchOutcome, retry_delay: timedelta
    ) -> ReviewSettleResult:
        if retry_delay < timedelta(0):
            raise ValueError("negative_dispatch_delay")
        message = claim.message
        identity = (message.review_id, message.dispatch_generation)
        async with _locked_review(self._pool, message.review_id) as (conn, review):
            if review is None or review["dispatch_generation"] != message.dispatch_generation:
                return "stale"
            owned = await conn.fetchrow(
                """WITH locked AS MATERIALIZED (
                       SELECT publish_lease_expires_at, dispatch_deadline FROM project_review_outbox
                       WHERE review_id=$1 AND dispatch_generation=$2 AND publish_lease_token=$3
                       FOR UPDATE
                   )
                   SELECT dispatch_deadline <= clock_timestamp() AS expired FROM locked
                   WHERE publish_lease_expires_at > clock_timestamp()""",
                *identity,
                claim.lease_token,
            )
            if owned is None:
                return "stale"
            if review["status"] not in ("pending_dispatch", "queued"):
                await _remove_outbox(conn, message)
                return "stale"
            if owned["expired"]:
                await _remove_outbox(conn, message)
                await _mark_failed(conn, message.review_id, "review_dispatch_failed")
                return "failed"
            if outcome == "confirmed":
                await _remove_outbox(conn, message)
                await conn.execute(
                    """UPDATE project_reviews SET status='queued'
                       WHERE review_id=$1 AND status='pending_dispatch'""",
                    message.review_id,
                )
                return "confirmed"
            await conn.execute(
                """UPDATE project_review_outbox SET publish_lease_token=NULL,
                          publish_lease_expires_at=NULL,
                          available_at=least(dispatch_deadline, clock_timestamp()+$3::interval)
                   WHERE review_id=$1 AND dispatch_generation=$2""",
                *identity,
                retry_delay,
            )
            return "retry_scheduled"


def _check_delivery(
    row: asyncpg.Record | None, generation: int
) -> ReviewDeliveryOutcome | asyncpg.Record:
    if row is None or generation > row["dispatch_generation"]:
        return "invalid_delivery"
    if generation < row["dispatch_generation"]:
        return "superseded"
    if row["status"] in ("finished", "failed"):
        return row["status"]
    if row["lease_active"]:
        return "busy"
    return row


def _owns(
    row: asyncpg.Record | None, message: ReviewJobMessage, token: UUID
) -> TypeGuard[asyncpg.Record]:
    return (
        row is not None
        and row["dispatch_generation"] == message.dispatch_generation
        and row["execution_lease_token"] == token
        and row["lease_active"] is True
    )


class PostgresReviewExecutionStore:
    def __init__(
        self,
        pool: asyncpg.Pool,
        *,
        lease_duration: timedelta,
        dispatch_timeout: timedelta,
        max_attempts: int,
    ) -> None:
        if min(lease_duration, dispatch_timeout) <= timedelta(0):
            raise ValueError("invalid_execution_timeout")
        if type(max_attempts) is not int or max_attempts < 1:
            raise ValueError("invalid_attempt_budget")
        self._pool = pool
        self._lease_duration = lease_duration
        self._dispatch_timeout = dispatch_timeout
        self._max_attempts = max_attempts

    async def claim(self, message: ReviewJobMessage) -> ReviewClaimResult:
        async with _locked_review(self._pool, message.review_id) as (conn, row):
            row = _check_delivery(row, message.dispatch_generation)
            if isinstance(row, str):
                return row
            expired = await _remove_outbox(conn, message)
            if expired and row["status"] != "running":
                await _mark_failed(conn, message.review_id, "review_dispatch_failed")
                return "failed"
            if row["attempt_count"] >= self._max_attempts:
                await _mark_failed(conn, message.review_id, "review_attempts_exhausted")
                return "failed"
            token = uuid4()
            count = await conn.fetchval(
                """UPDATE project_reviews SET status='running', attempt_count=attempt_count+1,
                          execution_lease_token=$2, execution_lease_expires_at=clock_timestamp()
                          + $3::interval WHERE review_id=$1 RETURNING attempt_count""",
                message.review_id,
                token,
                self._lease_duration,
            )
            return ReviewExecutionClaim(
                message=message,
                lease_token=token,
                attempt_count=count,
                scan=_scan_ref(row),
                workflow_version=row["workflow_version"],
                data_mode=row["data_mode"],
            )

    async def renew(self, message: ReviewJobMessage, lease_token: UUID) -> ReviewRenewResult:
        async with _locked_review(self._pool, message.review_id) as (conn, row):
            if not _owns(row, message, lease_token):
                return "lease_lost"
            await conn.execute(
                """UPDATE project_reviews SET execution_lease_expires_at=clock_timestamp()
                          + $2::interval WHERE review_id=$1""",
                message.review_id,
                self._lease_duration,
            )
            return "renewed"

    async def complete(
        self, message: ReviewJobMessage, lease_token: UUID, result: ReviewResult
    ) -> ReviewCompleteResult:
        async with _locked_review(self._pool, message.review_id) as (conn, row):
            if not _owns(row, message, lease_token):
                return "lease_lost"
            try:
                result = ReviewResult.model_validate(result.model_dump(warnings=False), strict=True)
            except ValidationError:
                return "invalid_result"
            if (result.review_id, result.scan, result.workflow_version) != (
                message.review_id,
                _scan_ref(row),
                row["workflow_version"],
            ):
                return "invalid_result"
            completed = await conn.fetchval(
                """UPDATE project_reviews SET status='finished', finished_at=clock_timestamp(),
                          result=$2::jsonb, execution_lease_token=NULL,
                          execution_lease_expires_at=NULL
                   WHERE review_id=$1 AND execution_lease_expires_at > clock_timestamp()
                   RETURNING review_id""",
                message.review_id,
                result.model_dump_json(),
            )
            return "finished" if completed is not None else "lease_lost"

    async def fail(
        self, message: ReviewJobMessage, lease_token: UUID, reason_code: ErrorCode
    ) -> ReviewFailResult:
        reason = _REASON.validate_python(reason_code)
        async with _locked_review(self._pool, message.review_id) as (conn, row):
            if not _owns(row, message, lease_token):
                return "lease_lost"
            await _mark_failed(conn, message.review_id, reason)
            return "failed"

    async def schedule_retry(
        self, message: ReviewJobMessage, lease_token: UUID, reason_code: ErrorCode, delay: timedelta
    ) -> ReviewRetryResult:
        reason = _REASON.validate_python(reason_code)
        if delay < timedelta(0):
            raise ValueError("negative_retry_delay")
        async with _locked_review(self._pool, message.review_id) as (conn, row):
            if not _owns(row, message, lease_token):
                return "lease_lost"
            if row["attempt_count"] >= self._max_attempts:
                await _mark_failed(conn, message.review_id, reason)
                return "failed"
            await conn.execute(
                """WITH retry AS (
                       UPDATE project_reviews SET status='pending_dispatch',
                           dispatch_generation=dispatch_generation+1, execution_lease_token=NULL,
                           execution_lease_expires_at=NULL WHERE review_id=$1
                       RETURNING review_id, dispatch_generation
                   )
                   INSERT INTO project_review_outbox
                       (review_id, dispatch_generation, available_at, dispatch_deadline)
                   SELECT review_id, dispatch_generation, statement_timestamp()+$2::interval,
                          statement_timestamp()+$2::interval+$3::interval FROM retry""",
                message.review_id,
                delay,
                self._dispatch_timeout,
            )
            return "retry_scheduled"

    async def finalize_dead_letter(self, message: ReviewJobMessage) -> ReviewDeliveryOutcome:
        async with _locked_review(self._pool, message.review_id) as (conn, row):
            row = _check_delivery(row, message.dispatch_generation)
            if isinstance(row, str):
                return row
            expired = await _remove_outbox(conn, message)
            reason = (
                "review_dispatch_failed"
                if expired and row["status"] != "running"
                else "review_dead_letter"
            )
            await _mark_failed(conn, message.review_id, reason)
            return "failed"
