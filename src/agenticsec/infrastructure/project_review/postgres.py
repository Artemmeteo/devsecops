"""PostgreSQL admission and history for Project Review."""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from uuid import UUID

import asyncpg
from pydantic import ConfigDict, TypeAdapter

from agenticsec.application.ports.project_review import (
    ReviewAdmissionFullError,
    ReviewIdempotencyConflictError,
    ReviewReceipt,
    ReviewStoreError,
    ReviewSubmission,
    StoredReview,
)
from project_review.models import ReviewResult, ReviewResultPayload, ReviewResultV2, ScanRef

_RESULT_PAYLOAD = TypeAdapter(ReviewResultPayload, config=ConfigDict(hide_input_in_errors=True))
_ADMISSION_LOCK = 0x526576696577
_INSERT_REVIEW = """
INSERT INTO project_reviews (review_id, run_id, project_id, snapshot_id, idempotency_key,
                             workflow_version, data_mode)
SELECT $1, id, project_id, snapshot_id, $7, $8, $9 FROM project_runs
WHERE id=$2 AND project_id=$3 AND snapshot_id=$4 AND profile_id=$5 AND profile_version=$6
RETURNING review_id, status, dispatch_generation
"""
_READ_REVIEW = """
SELECT v.review_id, v.run_id, v.project_id, v.snapshot_id, v.workflow_version, v.data_mode,
       v.status, v.dispatch_generation, v.created_at, v.finished_at, v.result::text, v.error_code,
       r.project_id AS run_project, r.snapshot_id AS run_snapshot, r.profile_id, r.profile_version
FROM project_reviews v JOIN project_runs r ON r.id=v.run_id
WHERE v.review_id=$1 AND v.project_id=ANY($2::text[])
"""


@contextmanager
def _storage_errors() -> Iterator[None]:
    try:
        yield
    except asyncpg.PostgresError, asyncpg.InterfaceError, OSError, ValueError, OverflowError:
        # Driver and validation errors can contain the failing row or bound JSON.
        raise ReviewStoreError("review_storage_error") from None


def _scan_ref(row: asyncpg.Record) -> ScanRef:
    if (row["project_id"], row["snapshot_id"]) != (row["run_project"], row["run_snapshot"]):
        raise ReviewStoreError("review_storage_error")
    return ScanRef(
        project_id=row["project_id"],
        run_id=row["run_id"],
        snapshot_id=row["snapshot_id"],
        profile_id=row["profile_id"],
        profile_version=row["profile_version"],
    )


def _result_matches_row(
    result: ReviewResultPayload, review_id: UUID, scan: ScanRef, workflow_version: int
) -> bool:
    expected_type = ReviewResultV2 if workflow_version == 2 else ReviewResult
    return isinstance(result, expected_type) and (
        result.review_id,
        result.scan,
        result.workflow_version,
    ) == (review_id, scan, workflow_version)


class PostgresReviewStore:
    def __init__(
        self,
        pool: asyncpg.Pool,
        max_unfinished: int,
        dispatch_timeout: timedelta = timedelta(seconds=60),
    ) -> None:
        if type(max_unfinished) is not int or max_unfinished < 1:
            raise ValueError("invalid_review_limit")
        self._pool = pool
        self._max_unfinished = max_unfinished
        if dispatch_timeout <= timedelta(0):
            raise ValueError("invalid_dispatch_timeout")
        self._dispatch_timeout = dispatch_timeout

    async def submit(self, submission: ReviewSubmission) -> ReviewReceipt:
        scan = submission.scan
        with _storage_errors():
            async with self._pool.acquire() as conn, conn.transaction(isolation="read_committed"):
                await conn.execute("SELECT pg_advisory_xact_lock($1)", _ADMISSION_LOCK)
                previous = await conn.fetchrow(
                    """SELECT review_id, run_id, status FROM project_reviews
                       WHERE project_id=$1 AND idempotency_key=$2""",
                    scan.project_id,
                    submission.idempotency_key,
                )
                if previous is not None:
                    if previous["run_id"] != scan.run_id:
                        raise ReviewIdempotencyConflictError("review_idempotency_conflict")
                    return ReviewReceipt(
                        review_id=previous["review_id"], status=previous["status"], replayed=True
                    )

                unfinished = await conn.fetchval(
                    """SELECT count(*) FROM project_reviews
                       WHERE status IN ('pending_dispatch', 'queued', 'running')"""
                )
                if unfinished >= self._max_unfinished:
                    raise ReviewAdmissionFullError("review_admission_full")
                row = await conn.fetchrow(
                    _INSERT_REVIEW,
                    submission.review_id,
                    scan.run_id,
                    scan.project_id,
                    scan.snapshot_id,
                    scan.profile_id,
                    scan.profile_version,
                    submission.idempotency_key,
                    submission.workflow_version,
                    submission.data_mode,
                )
                if row is None:
                    raise ReviewStoreError("review_scan_mismatch")
                await conn.execute(
                    """INSERT INTO project_review_outbox
                           (review_id, dispatch_generation, available_at, dispatch_deadline)
                       VALUES ($1, $2, statement_timestamp(),
                               statement_timestamp()+$3::interval)""",
                    row["review_id"],
                    row["dispatch_generation"],
                    self._dispatch_timeout,
                )
                return ReviewReceipt(
                    review_id=row["review_id"], status=row["status"], replayed=False
                )

    async def get_review(
        self, review_id: UUID, allowed_projects: frozenset[str]
    ) -> StoredReview | None:
        with _storage_errors():
            row = await self._pool.fetchrow(_READ_REVIEW, review_id, list(allowed_projects))
            if row is None:
                return None
            scan = _scan_ref(row)
            result = None
            if row["status"] == "finished":
                result = _RESULT_PAYLOAD.validate_json(row["result"], strict=True)
                if not _result_matches_row(result, review_id, scan, row["workflow_version"]):
                    raise ReviewStoreError("review_storage_error")
            return StoredReview(
                review_id=review_id,
                scan=scan,
                workflow_version=row["workflow_version"],
                data_mode=row["data_mode"],
                status=row["status"],
                dispatch_generation=row["dispatch_generation"],
                created_at=row["created_at"],
                finished_at=row["finished_at"],
                result=result,
                error_code=row["error_code"],
            )
