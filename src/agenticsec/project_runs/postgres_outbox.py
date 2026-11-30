from datetime import timedelta

import asyncpg

from .jobs import WorkerPool
from .outbox import DispatchOutcome, OutboxClaim, ProjectJobMessage, SettleResult
from .postgres import _database_errors
from .postgres_execution import finish_delivery_failure, lock_execution

_CLAIM_NEXT = """
WITH ready AS (
    SELECT execution_id, dispatch_generation FROM project_scan_outbox
    WHERE worker_pool=$1 AND closed_at IS NULL
      AND available_at <= clock_timestamp()
      AND (lease_token IS NULL OR lease_expires_at <= clock_timestamp())
    ORDER BY available_at, execution_id
    LIMIT 1 FOR UPDATE SKIP LOCKED
)
UPDATE project_scan_outbox o
SET lease_token=gen_random_uuid(), lease_expires_at=clock_timestamp()+$2::interval,
    publish_count=publish_count + (dispatch_deadline > clock_timestamp())::integer
FROM ready
WHERE o.execution_id=ready.execution_id AND o.dispatch_generation=ready.dispatch_generation
RETURNING o.execution_id, o.dispatch_generation, o.worker_pool, o.lease_token, o.publish_count,
          greatest(interval '0', least(o.dispatch_deadline, o.lease_expires_at)-clock_timestamp())
              AS publish_window
"""


class PostgresOutboxStore:
    def __init__(self, pool: asyncpg.Pool, *, lease_duration: timedelta, max_attempts: int) -> None:
        if lease_duration <= timedelta(0):
            raise ValueError("invalid_outbox_lease")
        if type(max_attempts) is not int or max_attempts < 1:
            raise ValueError("invalid_attempt_budget")
        self._pool = pool
        self._lease_duration = lease_duration
        self._max_attempts = max_attempts

    async def claim_next(self, pool: WorkerPool) -> OutboxClaim | None:
        # This statement takes only the outbox lock. Network I/O starts after its commit.
        with _database_errors():
            row = await self._pool.fetchrow(_CLAIM_NEXT, pool, self._lease_duration)
            if row is None:
                return None
            return OutboxClaim(
                message=ProjectJobMessage(
                    execution_id=row["execution_id"], dispatch_generation=row["dispatch_generation"]
                ),
                worker_pool=row["worker_pool"],
                lease_token=row["lease_token"],
                publish_count=row["publish_count"],
                publish_window=row["publish_window"],
            )

    async def settle(
        self, claim: OutboxClaim, outcome: DispatchOutcome, retry_delay: timedelta
    ) -> SettleResult:
        if retry_delay < timedelta(0):
            raise ValueError("negative_dispatch_delay")
        message = claim.message
        identity = (message.execution_id, message.dispatch_generation)
        with _database_errors():
            async with self._pool.acquire() as conn, conn.transaction(isolation="read_committed"):
                # All two-row operations, including worker claim/retry, lock execution first.
                state = await lock_execution(conn, message.execution_id)
                if (
                    state is None
                    or state.dispatch_generation != message.dispatch_generation
                    or state.job.worker_pool != claim.worker_pool
                ):
                    return "stale"
                row = await conn.fetchrow(
                    """WITH owned AS MATERIALIZED (
                           SELECT lease_expires_at, dispatch_deadline FROM project_scan_outbox
                           WHERE execution_id=$1 AND dispatch_generation=$2 AND lease_token=$3
                           FOR UPDATE
                       )
                       SELECT dispatch_deadline <= clock_timestamp() AS expired
                       FROM owned WHERE lease_expires_at > clock_timestamp()""",
                    *identity,
                    claim.lease_token,
                )
                if row is None:
                    return "stale"
                if outcome == "confirmed":
                    await conn.execute(
                        """DELETE FROM project_scan_outbox
                           WHERE execution_id=$1 AND dispatch_generation=$2""",
                        *identity,
                    )
                    if state.status == "pending_dispatch":
                        await conn.execute(
                            "UPDATE analyzer_executions SET status='queued' WHERE id=$1",
                            message.execution_id,
                        )
                    return "confirmed"
                if state.status != "pending_dispatch":
                    return "stale"
                if row["expired"]:
                    await finish_delivery_failure(
                        conn, state, "dispatch_failed", self._max_attempts
                    )
                    return "failed"
                await conn.execute(
                    """UPDATE project_scan_outbox
                       SET lease_token=NULL, lease_expires_at=NULL,
                           available_at=least(dispatch_deadline, clock_timestamp()+$3::interval)
                       WHERE execution_id=$1 AND dispatch_generation=$2""",
                    *identity,
                    retry_delay,
                )
                return "retry_scheduled"
