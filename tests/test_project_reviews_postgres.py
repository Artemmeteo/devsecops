import asyncio
import json
import os
from uuid import uuid4

import asyncpg
import pytest
from project_review.models import ReviewCoverageSummary, ReviewResult, ReviewResultV2, ScanRef
from pydantic import ValidationError

from agenticsec.application.ports.project_review import (
    ReviewAdmissionFullError,
    ReviewIdempotencyConflictError,
    ReviewReceipt,
    ReviewStore,
    ReviewStoreError,
    ReviewSubmission,
)
from agenticsec.infrastructure.project_review.postgres import PostgresReviewStore
from tests.test_project_runs_postgres import cluster as cluster
from tests.test_project_runs_postgres import pool as pool

pytestmark = pytest.mark.skipif(
    os.getenv("PROJECT_RUNS_TEST_POSTGRES") != "1", reason="requires a temporary PostgreSQL cluster"
)


async def submission(pool, project="demo"):
    scan = ScanRef(
        run_id=uuid4(),
        project_id=project,
        snapshot_id="a" * 64,
        profile_id="pilot",
        profile_version=1,
    )
    await pool.execute(
        """INSERT INTO project_runs (id, project_id, snapshot_id, profile_id, profile_version,
                 ci_run_id, idempotency_key, request_hash, accepted_at, omissions)
           VALUES ($1,$2,$3,$4,$5,'ci',$6,$3,now(),'[]')""",
        scan.run_id,
        project,
        scan.snapshot_id,
        scan.profile_id,
        scan.profile_version,
        str(scan.run_id),
    )
    return ReviewSubmission(review_id=uuid4(), scan=scan, workflow_version=1, idempotency_key="key")


async def test_concurrent_replays_preserve_status_settings_and_single_outbox(pool):
    store: ReviewStore = PostgresReviewStore(pool, 1)
    request = await submission(pool)
    requests = [request.model_copy(update={"review_id": uuid4()}) for _ in range(10)]
    receipts = await asyncio.gather(*(store.submit(attempt) for attempt in requests))
    (review_id,) = {r.review_id for r in receipts}
    assert [r.replayed for r in receipts].count(False) == 1
    assert review_id == requests[[r.replayed for r in receipts].index(False)].review_id
    assert {r.status for r in receipts} == {"pending_dispatch"}
    assert [
        tuple(row)
        for row in await pool.fetch(
            "SELECT review_id, dispatch_generation FROM project_review_outbox"
        )
    ] == [(review_id, 1)]
    await pool.execute(
        """UPDATE project_reviews SET status='running', attempt_count=1,
                  execution_lease_token=gen_random_uuid(),
                  execution_lease_expires_at=now()+interval '30 seconds'
           WHERE review_id=$1""",
        review_id,
    )
    replay = await store.submit(
        ReviewSubmission.model_validate(
            request.model_dump() | {"workflow_version": 2, "data_mode": None}
        )
    )
    assert replay == ReviewReceipt(review_id=review_id, replayed=True, status="running")
    stored = await store.get_review(review_id, frozenset({"demo"}))
    assert (stored.workflow_version, stored.data_mode, stored.status) == (
        1,
        "metadata_only",
        "running",
    )
    assert stored.scan == request.scan and stored.dispatch_generation == 1
    with pytest.raises(ReviewAdmissionFullError):
        await store.submit(request.model_copy(update={"idempotency_key": "another-key"}))
    with pytest.raises(ReviewIdempotencyConflictError):
        await store.submit(await submission(pool))


async def test_submit_and_read_unfinished_v2_without_data_mode(pool):
    store = PostgresReviewStore(pool, 1)
    original = await submission(pool)
    payload = original.model_dump(exclude={"data_mode"}) | {"workflow_version": 2}
    with pytest.raises(ValidationError, match="review_invalid_data_mode"):
        ReviewSubmission.model_validate(payload)

    request = ReviewSubmission.model_validate(payload | {"data_mode": None})
    receipt = await store.submit(request)
    assert receipt == ReviewReceipt(
        review_id=request.review_id, replayed=False, status="pending_dispatch"
    )
    saved = await store.get_review(receipt.review_id, frozenset({"demo"}))
    assert saved is not None
    assert (saved.workflow_version, saved.data_mode, saved.status) == (2, None, "pending_dispatch")
    assert saved.scan == request.scan
    assert saved.result is saved.finished_at is saved.error_code is None

    for version, mode in ((1, None), (2, "metadata_only"), (2, "approved_excerpts"), (3, None)):
        changes = {"workflow_version": version, "data_mode": mode}
        with pytest.raises(ValidationError, match="review_invalid_data_mode"):
            ReviewSubmission.model_validate(request.model_dump() | changes)
        with pytest.raises(ValidationError, match="review_invalid_data_mode"):
            type(saved).model_validate(saved.model_dump() | changes)


async def test_workflow_data_mode_check_applies_to_direct_inserts_and_updates(pool):
    request = await submission(pool)
    receipt = await PostgresReviewStore(pool, 1).submit(request)
    for version, mode, constraint in (
        (1, None, "project_reviews_workflow_data_mode_check"),
        (2, "metadata_only", "project_reviews_workflow_data_mode_check"),
        (2, "approved_excerpts", "project_reviews_workflow_data_mode_check"),
        (3, None, "project_reviews_workflow_data_mode_check"),
        (1, "unknown_mode", "project_reviews_data_mode_check"),
    ):
        with pytest.raises(asyncpg.CheckViolationError) as inserted:
            await pool.execute(
                """INSERT INTO project_reviews (run_id, project_id, snapshot_id, idempotency_key,
                                                workflow_version, data_mode)
                   VALUES ($1,$2,$3,'direct-insert',$4,$5)""",
                request.scan.run_id,
                request.scan.project_id,
                request.scan.snapshot_id,
                version,
                mode,
            )
        assert inserted.value.constraint_name == constraint
        with pytest.raises(asyncpg.CheckViolationError) as updated:
            await pool.execute(
                "UPDATE project_reviews SET workflow_version=$2, data_mode=$3 WHERE review_id=$1",
                receipt.review_id,
                version,
                mode,
            )
        assert updated.value.constraint_name == constraint


async def test_capacity_is_global_and_terminal_reviews_release_it(pool):
    store = PostgresReviewStore(pool, 1)
    requests = [await submission(pool, project) for project in ("one", "two")]
    results = await asyncio.gather(*(store.submit(r) for r in requests), return_exceptions=True)
    (accepted,) = [r for r in results if isinstance(r, ReviewReceipt)]
    (full,) = [i for i, r in enumerate(results) if isinstance(r, ReviewAdmissionFullError)]
    await pool.execute(
        "UPDATE project_reviews SET status='failed', finished_at=now(), error_code='timeout' "
        "WHERE review_id=$1",
        accepted.review_id,
    )
    second = await store.submit(requests[full])
    assert second.review_id != accepted.review_id and not second.replayed
    assert await pool.fetchval("SELECT count(*) FROM project_review_outbox") == 2


async def test_outbox_failure_rolls_back_and_key_is_available_for_retry(pool):
    request = await submission(pool)
    store = PostgresReviewStore(pool, 1)
    await pool.execute(
        "ALTER TABLE project_review_outbox ADD CONSTRAINT synthetic_private "
        "CHECK (dispatch_generation > 1)"
    )
    with pytest.raises(ReviewStoreError, match=r"^review_storage_error$") as caught:
        await store.submit(request)
    assert caught.value.__suppress_context__
    for query in (
        "SELECT count(*) FROM project_reviews",
        "SELECT count(*) FROM project_review_outbox",
    ):
        assert await pool.fetchval(query) == 0
    await pool.execute("ALTER TABLE project_review_outbox DROP CONSTRAINT synthetic_private")
    assert not (await store.submit(request)).replayed


@pytest.mark.parametrize(
    "field,value",
    [
        ("project_id", "other"),
        ("snapshot_id", "b" * 64),
        ("run_id", uuid4()),
        ("profile_id", "other"),
        ("profile_version", 2),
    ],
)
async def test_insert_requires_matching_scan(pool, field, value):
    request = await submission(pool)
    wrong = request.scan.model_copy(update={field: value})
    with pytest.raises(ReviewStoreError, match="review_scan_mismatch"):
        await PostgresReviewStore(pool, 1).submit(request.model_copy(update={"scan": wrong}))
    assert await pool.fetchval("SELECT count(*) FROM project_review_outbox") == 0


async def test_finished_result_is_scoped_and_checked_against_row_and_scan(pool):
    store = PostgresReviewStore(pool, 1)
    request = await submission(pool)
    receipt = await store.submit(request)
    allowed = frozenset({"demo"})
    result = ReviewResult(
        review_id=receipt.review_id,
        scan=request.scan,
        workflow_version=1,
        coverage_summary=ReviewCoverageSummary(outcome="completed", omissions=(), executions=()),
        verdicts=(),
        recommendations=(),
        processed_groups=(),
        over_budget_groups=(),
        role_provenance=(),
    )
    finish = """UPDATE project_reviews SET status='finished', finished_at=now(),
                result=$2::jsonb WHERE review_id=$1"""
    await pool.execute(finish, receipt.review_id, result.model_dump_json())
    stored = await store.get_review(receipt.review_id, allowed)
    assert stored.result == result and stored.finished_at >= stored.created_at
    assert await store.get_review(receipt.review_id, frozenset({"other"})) is None
    assert await store.get_review(uuid4(), allowed) is None
    payload = result.model_dump(mode="json")
    for changes in (
        {"review_id": str(uuid4())},
        {"workflow_version": 2},
        {"workflow_version": "1"},
        {"scan": payload["scan"] | {"profile_version": 2}},
        {"private_marker": "raw"},
    ):
        await pool.execute(finish, receipt.review_id, json.dumps(payload | changes))
        with pytest.raises(ReviewStoreError, match=r"^review_storage_error$"):
            await store.get_review(receipt.review_id, allowed)
    await pool.execute(finish, receipt.review_id, result.model_dump_json())
    await pool.execute(
        "UPDATE project_runs SET snapshot_id=$2 WHERE id=$1", request.scan.run_id, "c" * 64
    )
    with pytest.raises(ReviewStoreError, match=r"^review_storage_error$"):
        await store.get_review(receipt.review_id, allowed)


async def test_read_rejects_invalid_v2_result_with_safe_storage_error(pool):
    store = PostgresReviewStore(pool, 1)
    original = await submission(pool)
    request = ReviewSubmission.model_validate(
        original.model_dump() | {"workflow_version": 2, "data_mode": None}
    )
    receipt = await store.submit(request)
    result = ReviewResultV2(
        schema_version=2,
        workflow_version=2,
        review_id=receipt.review_id,
        scan=request.scan,
        coverage_summary=ReviewCoverageSummary(outcome="completed", omissions=(), executions=()),
        batches=(),
        recommendations=(),
        recommendation_gaps=(),
        over_budget_groups=(),
        role_provenance=(),
        outcome="completed",
    )
    payload = result.model_dump(mode="json")
    legacy = result.model_dump(
        mode="json", exclude={"batches", "recommendation_gaps", "outcome"}
    ) | {"schema_version": 1, "verdicts": [], "processed_groups": []}
    marker = "private-fixture-content"
    finish = """UPDATE project_reviews SET status='finished', finished_at=now(),
                result=$2::jsonb WHERE review_id=$1"""
    for invalid in (
        legacy,
        payload | {"schema_version": "2"},
        payload | {"review_id": str(uuid4())},
        payload | {"scan": payload["scan"] | {"profile_version": 2}},
        payload | {"text": marker},
    ):
        await pool.execute(finish, receipt.review_id, json.dumps(invalid))
        with pytest.raises(ReviewStoreError, match=r"^review_storage_error$") as caught:
            await store.get_review(receipt.review_id, frozenset({"demo"}))
        assert marker not in str(caught.value)


async def test_terminal_constraints_reject_incomplete_or_unsafe_states(pool):
    receipt = await PostgresReviewStore(pool, 1).submit(await submission(pool))
    for status, finished, result, code in (
        ("finished", True, None, None),
        ("finished", False, "{}", None),
        ("failed", True, None, None),
        ("failed", True, None, "unsafe detail"),
        ("running", True, None, None),
        ("queued", False, "{}", None),
        ("failed", True, "{}", "timeout"),
        ("finished", True, "{}", "timeout"),
    ):
        with pytest.raises(asyncpg.CheckViolationError):
            await pool.execute(
                """UPDATE project_reviews SET status=$2, finished_at=CASE WHEN $3
                THEN clock_timestamp() END, result=$4::jsonb, error_code=$5 WHERE review_id=$1""",
                receipt.review_id,
                status,
                finished,
                result,
                code,
            )
