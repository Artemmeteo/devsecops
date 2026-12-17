import asyncio
import os
from contextlib import nullcontext
from datetime import UTC, datetime, timedelta
from io import BytesIO
from unittest.mock import AsyncMock, create_autospec
from uuid import UUID, uuid4

import pytest
from project_review.application.budget import ReviewBudgetLimits
from project_review.application.ports import ReviewReportReader, ReviewReportUnavailableError
from project_review.models import (
    ReviewCoverageSummary,
    ReviewReport,
    ReviewResult,
    ReviewResultV2,
    ScanRef,
)
from pydantic import ValidationError

from agenticsec.app import create_app
from agenticsec.application.ports.project_review import (
    ReviewAdmissionFullError,
    ReviewIdempotencyConflictError,
    ReviewJobMessage,
    ReviewReceipt,
    ReviewStore,
    ReviewStoreError,
    StoredReview,
)
from agenticsec.config import ProjectReviewSettings, Settings
from agenticsec.infrastructure.project_review.postgres_dispatch import PostgresReviewExecutionStore
from agenticsec.project_runs.queries import RunQueries, RunReportProjection
from agenticsec.services.project_review_worker import ProjectReviewWorker
from agenticsec.services.project_reviews import ProjectReviews
from tests.conftest import serve_app
from tests.fakes import DATABASE_DSN, create_healthy_pool
from tests.test_project_run_api import AUTH, HEADERS, OTHER, run_settings
from tests.test_project_runs_postgres import cluster as cluster
from tests.test_project_runs_postgres import pool as pool

SCAN = ScanRef(
    run_id=UUID(int=1),
    project_id="demo",
    snapshot_id="a" * 64,
    profile_id="pilot",
    profile_version=1,
)
REPORT = ReviewReport(scan=SCAN, outcome="partial", executions=())
REVIEW_ID = UUID(int=2)
CREATE = f"/api/v1/runs/{SCAN.run_id}/reviews"
DETAIL = f"/api/v1/reviews/{REVIEW_ID}"
REPORT_URL = f"/api/v1/runs/{SCAN.run_id}/report"


def review_settings():
    return run_settings(None).model_copy(update={"project_review": ProjectReviewSettings()})


def test_review_settings_are_opt_in_and_support_env_overrides(monkeypatch):
    assert Settings(database_dsn=DATABASE_DSN).project_review is None
    monkeypatch.setenv("AGENTICSEC_PROJECT_REVIEW", "{}")
    assert Settings(database_dsn=DATABASE_DSN).project_review == ProjectReviewSettings(
        max_pending_reviews=32,
        dispatch_timeout_seconds=60,
        outbox_lease_seconds=20,
        execution_lease_seconds=30,
        renew_interval_seconds=5,
        execution_timeout_seconds=250,
        max_attempts=3,
    )
    monkeypatch.setenv("AGENTICSEC_PROJECT_REVIEW__MAX_PENDING_REVIEWS", "5")
    assert Settings(database_dsn=DATABASE_DSN).project_review == ProjectReviewSettings(
        max_pending_reviews=5
    )


@pytest.mark.parametrize(
    "field",
    [
        "max_pending_reviews",
        "dispatch_timeout_seconds",
        "outbox_lease_seconds",
        "execution_lease_seconds",
        "renew_interval_seconds",
        "execution_timeout_seconds",
        "budget_deadline_seconds",
        "network_timeout_seconds",
        "budget_max_tokens",
        "budget_max_requests",
        "max_attempts",
    ],
)
def test_review_settings_require_positive_values(field):
    with pytest.raises(ValidationError, match=field):
        ProjectReviewSettings.model_validate({field: 0})


def test_review_deadline_reserves_ten_seconds_for_completion():
    config = ProjectReviewSettings()
    assert (config.budget_deadline_seconds, config.execution_timeout_seconds) == (240, 250)
    with pytest.raises(ValidationError, match="ten_second_margin"):
        ProjectReviewSettings(execution_timeout_seconds=249)
    assert ProjectReviewSettings(budget_deadline_seconds=110, execution_timeout_seconds=120)


@pytest.mark.parametrize("renew", [30, 31])
def test_review_renewal_precedes_expiration(renew):
    with pytest.raises(ValidationError, match="renewal_interval"):
        ProjectReviewSettings(renew_interval_seconds=renew)


@pytest.fixture
async def api():
    app = create_app(review_settings(), create_healthy_pool)
    reader = create_autospec(ReviewReportReader, instance=True)
    reader.get_report.return_value = REPORT
    store = create_autospec(ReviewStore, instance=True)
    async with serve_app(app) as client:
        app.state.project_reviews = ProjectReviews(reader, store)
        yield client, reader, store


@pytest.mark.parametrize(
    "headers",
    [{}, AUTH | {"Authorization": "Bearer unknown"}, [*AUTH.items(), *AUTH.items()]],
)
async def test_both_routes_require_a_single_authorized_token(api, headers):
    client, reader, store = api
    for response in (
        await client.post(CREATE, headers=headers, content=b"private"),
        await client.get(DETAIL, headers=headers),
    ):
        assert response.status_code == 401
        assert response.json() == {"code": "invalid_token"}
        assert response.headers["WWW-Authenticate"] == "Bearer"
    reader.get_report.assert_not_awaited()
    store.get_review.assert_not_awaited()


@pytest.mark.parametrize(
    "headers",
    [
        AUTH,
        HEADERS | {"Idempotency-Key": ""},
        HEADERS | {"Idempotency-Key": "x" * 129},
        HEADERS | {"Idempotency-Key": "bad key"},
        [*AUTH.items(), ("Idempotency-Key", b"caf\xe9")],
        [*HEADERS.items(), ("idempotency-key", "second")],
    ],
)
async def test_rejects_missing_duplicate_or_invalid_idempotency_key(api, headers):
    client, reader, _ = api
    response = await client.post(CREATE, headers=headers)
    assert response.status_code == 400
    assert response.json() == {"code": "invalid_idempotency_key"}
    reader.get_report.assert_not_awaited()


@pytest.mark.parametrize(
    "body", [b"{}", b" ", b'{"project_id":"private"}', b'{"data_mode":"approved_excerpts"}']
)
async def test_post_rejects_any_nonempty_body_without_echo(api, body):
    client, reader, _ = api
    response = await client.post(CREATE, headers=HEADERS, content=body)
    assert response.status_code == 400
    assert response.json() == {"code": "unexpected_request_body"}
    reader.get_report.assert_not_awaited()


async def test_post_and_replay_return_accepted_location_and_current_status(api):
    client, reader, store = api
    reader.get_report.return_value = REPORT.model_copy(
        update={"scan": SCAN.model_copy(update={"profile_id": "project-pilot"})}
    )
    store.submit.side_effect = [
        ReviewReceipt(review_id=REVIEW_ID, replayed=False, status="pending_dispatch"),
        ReviewReceipt(review_id=REVIEW_ID, replayed=True, status="running"),
    ]
    for status in ("pending_dispatch", "running"):
        response = await client.post(CREATE, headers=HEADERS | {"Idempotency-Key": "!" * 128})
        assert response.status_code == 202
        submission = store.submit.await_args.args[0]
        assert submission.workflow_version == 2
        assert submission.scan.profile_id == "project-pilot"
        assert response.headers["Location"] == DETAIL
        assert response.json() == {"review_id": str(REVIEW_ID), "status": status}
    assert reader.get_report.await_count == store.submit.await_count == 2
    assert all(call.args[0].idempotency_key == "!" * 128 for call in store.submit.await_args_list)


async def test_post_hides_invalid_unknown_and_foreign_runs(api):
    client, reader, store = api
    reader.get_report.side_effect = [None, REPORT]
    responses = (
        await client.post("/api/v1/runs/invalid/reviews", headers=HEADERS),
        await client.post(f"/api/v1/runs/{uuid4()}/reviews", headers=HEADERS),
        await client.post(CREATE, headers=OTHER | {"Idempotency-Key": "key"}),
    )
    assert all(r.status_code == 404 and r.json() == {"code": "run_not_found"} for r in responses)
    reader.get_report.assert_awaited_with(SCAN.run_id, frozenset({"other"}))
    assert reader.get_report.await_count == 2
    store.submit.assert_not_awaited()


async def test_post_returns_conflict_until_report_is_ready(api):
    client, reader, store = api
    reader.get_report.return_value = "not_ready"
    response = await client.post(CREATE, headers=HEADERS)
    assert response.status_code == 409 and response.json() == {"code": "report_not_ready"}
    store.submit.assert_not_awaited()


@pytest.mark.parametrize(
    ("failure", "status", "code"),
    [
        (ReviewIdempotencyConflictError, 409, "idempotency_conflict"),
        (ReviewAdmissionFullError, 503, "review_admission_full"),
        (ReviewStoreError, 503, "review_store_unavailable"),
    ],
)
async def test_post_translates_store_errors_without_details(api, failure, status, code):
    client, _, store = api
    store.submit.side_effect = failure("private database detail")
    response = await client.post(CREATE, headers=HEADERS)
    assert response.status_code == status and response.json() == {"code": code}
    assert "location" not in response.headers
    if status == 503:
        assert response.headers["Retry-After"] == "1"


async def test_post_returns_safe_503_when_reader_fails(api):
    client, reader, store = api
    reader.get_report.side_effect = ReviewReportUnavailableError()
    response = await client.post(CREATE, headers=HEADERS)
    assert response.status_code == 503 and response.json() == {"code": "review_store_unavailable"}
    store.submit.assert_not_awaited()


@pytest.mark.parametrize("status", ["pending_dispatch", "finished", "failed"])
async def test_get_returns_only_public_status_and_terminal_data(api, status):
    client, _, store = api
    now = datetime(2026, 1, 1, tzinfo=UTC)
    result = (
        ReviewResult(
            review_id=REVIEW_ID,
            scan=SCAN,
            workflow_version=1,
            coverage_summary=ReviewCoverageSummary.from_report(REPORT),
            verdicts=(),
            recommendations=(),
            processed_groups=(),
            over_budget_groups=(),
            role_provenance=(),
        )
        if status == "finished"
        else None
    )
    code = "review_timeout" if status == "failed" else None
    store.get_review.return_value = StoredReview(
        review_id=REVIEW_ID,
        scan=SCAN,
        status=status,
        workflow_version=1,
        dispatch_generation=1,
        created_at=now,
        finished_at=now if status != "pending_dispatch" else None,
        result=result,
        error_code=code,
    )
    response = await client.get(DETAIL, headers=AUTH)
    assert response.status_code == 200
    assert response.json() == {
        "review_id": str(REVIEW_ID),
        "run_id": str(SCAN.run_id),
        "snapshot_id": SCAN.snapshot_id,
        "status": status,
        "workflow_version": 1,
        "result": result.model_dump(mode="json") if result else None,
        "error_code": code,
    }
    store.get_review.assert_awaited_once_with(REVIEW_ID, frozenset({"demo", "shared"}))


async def test_get_returns_finished_v2_with_partial_result(api):
    client, _, store = api
    now = datetime(2026, 1, 1, tzinfo=UTC)
    result = ReviewResultV2(
        schema_version=2,
        workflow_version=2,
        review_id=REVIEW_ID,
        scan=SCAN,
        coverage_summary=ReviewCoverageSummary.from_report(REPORT),
        batches=(),
        recommendations=(),
        recommendation_gaps=(),
        over_budget_groups=("deferred-group",),
        role_provenance=(),
        outcome="partial",
    )
    store.get_review.return_value = StoredReview(
        review_id=REVIEW_ID,
        scan=SCAN,
        status="finished",
        workflow_version=2,
        dispatch_generation=1,
        created_at=now,
        finished_at=now,
        result=result,
        error_code=None,
    )

    response = await client.get(DETAIL, headers=AUTH)
    assert response.status_code == 200
    assert response.json() == {
        "review_id": str(REVIEW_ID),
        "run_id": str(SCAN.run_id),
        "snapshot_id": SCAN.snapshot_id,
        "status": "finished",
        "workflow_version": 2,
        "result": result.model_dump(mode="json"),
        "error_code": None,
    }
    assert response.json()["result"]["outcome"] == "partial"
    store.get_review.assert_awaited_once_with(REVIEW_ID, frozenset({"demo", "shared"}))


async def test_get_hides_invalid_unknown_and_foreign_reviews(api):
    client, _, store = api
    store.get_review.return_value = None
    responses = (
        await client.get("/api/v1/reviews/invalid", headers=AUTH),
        await client.get(f"/api/v1/reviews/{uuid4()}", headers=AUTH),
        await client.get(DETAIL, headers=OTHER),
    )
    assert all(r.status_code == 404 and r.json() == {"code": "review_not_found"} for r in responses)
    assert store.get_review.await_count == 2
    store.get_review.assert_awaited_with(REVIEW_ID, frozenset({"other"}))


async def test_get_returns_safe_503_when_store_fails(api):
    client, _, store = api
    store.get_review.side_effect = ReviewStoreError("private database detail")
    response = await client.get(DETAIL, headers=AUTH)
    assert response.status_code == 503 and response.json() == {"code": "review_store_unavailable"}


@pytest.mark.parametrize("enabled", [False, True])
async def test_opt_in_and_review_store_availability_leave_scan_report_independent(enabled):
    settings = review_settings() if enabled else run_settings(None)
    app = create_app(settings, create_healthy_pool)
    queries = create_autospec(RunQueries, instance=True)
    queries.get_report.return_value = RunReportProjection(
        **SCAN.model_dump(), outcome="partial", results=(), omissions=()
    )
    async with serve_app(app) as client:
        app.state.run_queries = queries
        schema = (await client.get("/openapi.json")).json()["paths"]
        assert all(
            (path in schema) is enabled
            for path in (
                "/api/v1/runs/{run_id}/reviews",
                "/api/v1/reviews/{review_id}",
            )
        )
        for response in (
            await client.post(CREATE, headers=HEADERS),
            await client.get(DETAIL, headers=AUTH),
        ):
            assert response.status_code == (503 if enabled else 404)
            if enabled:
                assert response.json() == {"code": "review_store_unavailable"}
        scan_report = await client.get(REPORT_URL, headers=AUTH)
        assert scan_report.status_code == 200 and scan_report.json()["outcome"] == "partial"


@pytest.mark.skipif(
    os.getenv("PROJECT_RUNS_TEST_POSTGRES") != "1", reason="requires a temporary PostgreSQL cluster"
)
@pytest.mark.parametrize("profile_id", ["project-analysis", "project-pilot"])
async def test_http_admission_and_replay_with_postgres(pool, profile_id, monkeypatch):
    async def pool_factory(settings):
        return pool

    def app():
        config = ProjectReviewSettings(dispatch_timeout_seconds=17)
        return create_app(
            run_settings(None).model_copy(update={"project_review": config}), pool_factory
        )

    # The fixture owns the pool shared by the two API lifespans.
    monkeypatch.setattr("agenticsec.app.close_database_pool", AsyncMock())
    await pool.execute(
        """INSERT INTO project_runs (id, project_id, snapshot_id, profile_id, profile_version,
                   ci_run_id, idempotency_key, request_hash, accepted_at, omissions)
           VALUES ($1,'demo',$2,$3,1,'ci','scan-key',$2,now(),'[]')""",
        SCAN.run_id,
        SCAN.snapshot_id,
        profile_id,
    )
    async with serve_app(app()) as client:
        denied = await client.post(CREATE, headers=OTHER | {"Idempotency-Key": "key"})
        assert denied.status_code == 404 and denied.json() == {"code": "run_not_found"}
        first = await client.post(CREATE, headers=HEADERS)
    async with serve_app(app()) as client:
        repeat = await client.post(CREATE, headers=HEADERS)
        assert first.status_code == repeat.status_code == 202 and first.json() == repeat.json()
        assert first.json()["status"] == "pending_dispatch"
        detail = first.headers["Location"]
        assert detail == repeat.headers["Location"]
        response = await client.get(detail, headers=AUTH)
        assert response.status_code == 200
        assert response.json()["run_id"] == str(SCAN.run_id)
        assert response.json()["review_id"] == first.json()["review_id"]
        assert response.json()["status"] == "pending_dispatch"
        foreign = await client.get(detail, headers=OTHER)
        assert foreign.status_code == 404 and foreign.json() == {"code": "review_not_found"}
        assert await pool.fetchval("SELECT count(*) FROM project_reviews") == 1
        assert response.json()["workflow_version"] == 2
        rows = await pool.fetch("SELECT review_id, dispatch_generation FROM project_review_outbox")
        assert [tuple(row) for row in rows] == [(UUID(first.json()["review_id"]), 1)]
        assert await pool.fetchval(
            "SELECT dispatch_deadline - available_at FROM project_review_outbox"
        ) == timedelta(seconds=17)
        reader, workflow = AsyncMock(), AsyncMock()
        worker = ProjectReviewWorker(
            PostgresReviewExecutionStore(
                pool,
                lease_duration=timedelta(seconds=30),
                dispatch_timeout=timedelta(seconds=17),
                max_attempts=3,
            ),
            reader,
            workflow,
            renew_interval=timedelta(seconds=5),
            execution_timeout=timedelta(seconds=250),
            retry_delay=timedelta(seconds=1),
            allowed_projects=frozenset({"other"}),
            budget_limits=ReviewBudgetLimits(),
        )
        message = ReviewJobMessage(
            schema_version=1,
            review_id=UUID(first.json()["review_id"]),
            dispatch_generation=1,
        )
        assert await worker.handle(message) == "ack"
        reader.get_report.assert_not_awaited()
        workflow.run.assert_not_awaited()
        final = (await client.get(detail, headers=AUTH)).json()
        assert (final["status"], final["error_code"]) == ("failed", "review_project_denied")


@pytest.mark.skipif(
    os.getenv("PROJECT_RUNS_TEST_POSTGRES") != "1", reason="requires a temporary PostgreSQL cluster"
)
@pytest.mark.parametrize("requests", [1, 2])
async def test_bootstrapped_review_commits_before_ack(pool, tmp_path, monkeypatch, requests):
    pytest.importorskip("httpx2", reason="requires project-review-llm")
    from agenticsec.bootstrap import project_review as bootstrap
    from agenticsec.config import RabbitSettings
    from agenticsec.infrastructure.rabbitmq import project_review as amqp
    from agenticsec.project_inputs.local_reader import project_snapshot_store
    from agenticsec.project_runs.results import FileLocation
    from tests.test_project_review_pipeline_live import (
        ExcerptRouter,
        install_mock_router,
        seed_finished_scan,
        worker_config,
    )

    router = ExcerptRouter()
    install_mock_router(monkeypatch, router.respond)
    monkeypatch.setenv("AGENTICSEC_PROJECT_REVIEW_WORKER", worker_config())
    settings = run_settings(tmp_path).model_copy(
        update={
            "project_review": ProjectReviewSettings(budget_max_requests=requests),
        }
    )
    snapshot = project_snapshot_store(tmp_path, "demo").build(
        "demo", [("src/demo.py", BytesIO(router.source()))]
    )
    run_id = await seed_finished_scan(
        pool,
        project="demo",
        snapshot_id=snapshot,
        location=FileLocation(path="src/demo.py", start_line=4),
    )

    async def pool_factory(settings):
        return pool

    monkeypatch.setattr("agenticsec.app.close_database_pool", AsyncMock())
    monkeypatch.setattr(bootstrap, "_database", lambda settings: nullcontext(pool))
    monkeypatch.setattr(bootstrap, "_broker", lambda *args: nullcontext(None))
    async with serve_app(create_app(settings, pool_factory)) as client:
        response = await client.post(f"/api/v1/runs/{run_id}/reviews", headers=HEADERS)
        assert response.status_code == 202
        location = response.headers["Location"]
        message = ReviewJobMessage(
            schema_version=1, review_id=UUID(response.json()["review_id"]), dispatch_generation=1
        )
        delivery = AsyncMock()
        delivery.body = message.model_dump_json().encode()
        delivery.content_type = "application/json"
        delivery.message_id = amqp.message_id(message)
        delivery.redelivered = False
        delivery.headers = {}

        async def ack():
            assert router.violation is None
            final = (await client.get(location, headers=AUTH)).raise_for_status()
            router.check_private(final.text, "source in response")
            assert final.json()["status"] == "finished"
            result = ReviewResultV2.model_validate_json(
                await pool.fetchval(
                    "SELECT result::text FROM project_reviews WHERE review_id=$1", message.review_id
                )
            )
            assert final.json()["result"] == result.model_dump(mode="json")
            (assessment,) = result.batches[0].assessments
            assert assessment.verdict == "supported"
            assert result.outcome == ("partial" if requests == 1 else "completed")
            if requests == 1:
                (gap,) = result.recommendation_gaps
                assert gap.finding_ref == assessment.finding_ref
                assert gap.reason == "review_request_budget_exhausted"
                assert not result.recommendations
            else:
                (recommendation,) = result.recommendations
                assert recommendation.finding_refs == (assessment.finding_ref,)
                assert recommendation.excerpt_refs == (assessment.excerpt_ref,)
            assert [p.prompt_version for p in result.role_provenance] == [3, 2][:requests]
            assert [p.reported_model_id for p in result.role_provenance] == [
                "test/evidence",
                "test/writer",
            ][:requests]
            counters = await pool.fetchrow(
                "SELECT model_requests_used, model_tokens_charged "
                "FROM project_reviews WHERE review_id=$1",
                message.review_id,
            )
            assert tuple(counters) == (requests, requests * 160)

        delivery.ack.side_effect = ack

        async def consume(connection, rabbit, worker, **kwargs):
            await amqp.consume_delivery(delivery, worker.handle, rabbit)

        monkeypatch.setattr(bootstrap, "consume_worker", consume)
        await bootstrap.run_llm_worker(
            settings, RabbitSettings(url="amqp://localhost/", _env_file=None), asyncio.Event()
        )
        delivery.ack.assert_awaited_once()
        assert router.calls == requests
