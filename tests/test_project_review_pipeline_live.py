import asyncio
import json
import os
from contextlib import AsyncExitStack
from datetime import timedelta
from uuid import UUID, uuid4

import aio_pika
import asyncpg
import pytest
from project_review.application.context import ReviewContextPreparer
from project_review.application.context_workflow import ContextReviewWorkflow
from project_review.application.errors import TransientRoleError
from project_review.models import (
    AssessedFinding,
    ExcerptRef,
    Recommendation,
    RoleProvenance,
    SourceExcerpt,
)

from agenticsec.application.ports.project_review import ReviewJobMessage
from agenticsec.bootstrap.project_review import run_worker
from agenticsec.config import ProjectReviewSettings, RabbitSettings, Settings
from agenticsec.infrastructure.rabbitmq import project_review as transport
from agenticsec.project_runs.jobs import WorkerPool
from agenticsec.project_runs.postgres_execution import PostgresExecutionStore
from agenticsec.project_runs.postgres_submission import PostgresRunSubmissionStore
from agenticsec.project_runs.results import FileLocation, Finding
from tests.test_project_pipeline_live import (
    PROJECT,
    ROOT,
    project_scan_stack,
    stack_api,
    until,
    upload_snapshot,
)
from tests.test_project_runs_postgres import completed, make_submission

pytestmark = pytest.mark.skipif(
    os.getenv("PROJECT_REVIEW_TEST_DOCKER") != "1",
    reason="requires a dedicated review Docker stack",
)


@pytest.fixture
def review_config():
    return ProjectReviewSettings()


@pytest.fixture
def review_stack(tmp_path, review_config):
    with project_scan_stack(
        tmp_path,
        pools=(WorkerPool.code, WorkerPool.config),
        additional_files=(ROOT / "compose.project-review.yml",),
        environment={
            "AGENTICSEC_PROJECT_REVIEW": review_config.model_dump_json(),
            "AGENTICSEC_FOUNDATION_SMOKE_ENABLED": "true",
            "PROJECT_SCAN_RABBITMQ_PASSWORD": uuid4().hex,
        },
    ) as (compose, owner, other):
        compose.run("stop", "project-sender")
        yield compose, owner, other


def provenance(role):
    return RoleProvenance(
        role=role,
        prompt_version=3 if role == "evidence_verifier" else 2,
        provider="openrouter",
        requested_model_id="synthetic",
    )


class Roles:
    def __init__(self):
        self.verifications = 0

    async def read_context(self, scan, finding_ref, location):
        return SourceExcerpt(
            ref=ExcerptRef(finding_ref=finding_ref, path=location.path, start_line=1, end_line=1),
            text="Synthetic",
        )

    async def verify(self, findings, *, budget):
        await budget.reserve(10)
        self.verifications += 1
        if self.verifications == 1:
            raise TransientRoleError()
        (item,) = findings
        return (
            AssessedFinding(
                finding_ref=item.finding.ref,
                verdict="supported",
                rationale="Synthetic evidence",
                evidence_kind="source_excerpt",
                excerpt_ref=item.excerpt.ref,
            ),
        ), provenance("evidence_verifier")

    async def recommend(self, group_id, supported, coverage, *, budget):
        await budget.reserve(10)
        ((_, verdict),) = supported
        return (
            Recommendation(
                group_id=group_id,
                action="Review",
                priority="low",
                rationale="Synthetic",
                finding_refs=(verdict.finding_ref,),
                excerpt_refs=(verdict.excerpt_ref,),
            ),
        ), provenance("recommendation_writer")


async def seed_finished_scan(
    pool: asyncpg.Pool,
    *,
    project: str = PROJECT,
    snapshot_id: str | None = None,
    profile_id: str | None = None,
    location: FileLocation | None = None,
) -> UUID:
    window = timedelta(minutes=1)
    request = make_submission(WorkerPool.code, project=project)
    identity = {
        key: value
        for key, value in {"snapshot_id": snapshot_id, "profile_id": profile_id}.items()
        if value is not None
    }
    if identity:
        jobs = tuple(job.model_copy(update=identity) for job in request.plan.jobs)
        plan = request.plan.model_copy(update=identity | {"jobs": jobs})
        request = request.model_copy(update={"plan": plan})
    await PostgresRunSubmissionStore(pool, {WorkerPool.code: 1}, window).submit(request)
    store = PostgresExecutionStore(
        pool, lease_duration=window, dispatch_timeout=window, max_attempts=1
    )
    execution_id = request.plan.jobs[0].execution_id
    claim = await store.claim(execution_id, 1, WorkerPool.code)
    finding = Finding(
        finding_id=uuid4(),
        rule_id="synthetic",
        severity="low",
        location=location or FileLocation(path="src/demo.py", start_line=1),
    )
    result = completed(claim).model_copy(update={"findings": (finding,)})
    assert await store.complete(execution_id, claim.lease_token, result) == "finished"
    return request.plan.run_id


def worker_connections(compose):
    password = compose.env["POSTGRES_PASSWORD"]
    dsn = (
        f"postgresql://agenticsec:{password}@127.0.0.1:{compose.port('postgres', 5432)}/agenticsec"
    )
    settings = Settings(
        database_dsn=dsn,
        project_review=ProjectReviewSettings(),
        snapshot_upload_grants=json.loads(compose.env["AGENTICSEC_SNAPSHOT_UPLOAD_GRANTS"]),
        _env_file=None,
    )
    broker_password = compose.env["PROJECT_SCAN_RABBITMQ_PASSWORD"]
    port = compose.port("rabbitmq", 5672)
    rabbit = RabbitSettings(
        url=f"amqp://scan:{broker_password}@127.0.0.1:{port}/project-scan",
        queue_ttl_ms=int(compose.env["AGENTICSEC_PROJECT_RABBITMQ_QUEUE_TTL_MS"]),
        _env_file=None,
    )
    return settings, rabbit


def observe_deliveries(monkeypatch: pytest.MonkeyPatch) -> asyncio.Queue[str]:
    observed: asyncio.Queue[str] = asyncio.Queue()
    consume = transport.consume_delivery

    async def observe(delivery, handler, settings, **kwargs):
        await consume(delivery, handler, settings, **kwargs)
        observed.put_nowait(delivery.message_id)

    monkeypatch.setattr(transport, "consume_delivery", observe)
    return observed


async def test_review_retry_and_duplicate_keep_one_result(review_stack, monkeypatch):
    compose, owner, _ = review_stack
    settings, rabbit = worker_connections(compose)
    pytest.importorskip("opentelemetry.sdk.trace", reason="requires project-review-telemetry")
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    from agenticsec.infrastructure.project_review.telemetry.otel import OpenTelemetryReviewTelemetry

    sink = InMemorySpanExporter()
    telemetry = OpenTelemetryReviewTelemetry(sink)
    roles = Roles()
    stop = asyncio.Event()
    observed = observe_deliveries(monkeypatch)
    async with (
        asyncpg.create_pool(settings.database_dsn.unicode_string(), min_size=1) as pool,
        stack_api(compose, owner) as api,
    ):
        run_id = await seed_finished_scan(pool)
        base = f"/api/v1/runs/{run_id}"
        report = (await api.get(base + "/report")).raise_for_status().json()
        assert report["results"][0]["findings"][0]["rule_id"] == "synthetic"
        headers = {"Idempotency-Key": "synthetic-review"}
        response = await api.post(base + "/reviews", headers=headers)
        assert response.status_code == 202
        review_id = UUID(response.json()["review_id"])
        location = response.headers["Location"]

        async def read():
            return (await api.get(location)).raise_for_status().json()

        async with AsyncExitStack() as cleanup, asyncio.timeout(50), asyncio.TaskGroup() as group:
            cleanup.push_async_callback(telemetry.close)
            group.create_task(
                run_worker(
                    settings,
                    rabbit,
                    stop,
                    workflow=ContextReviewWorkflow(
                        ReviewContextPreparer(roles), roles, roles, 1, telemetry=telemetry
                    ),
                    telemetry=telemetry,
                )
            )
            final = await until(read, lambda row: row["status"] in ("finished", "failed"), "review")
            assert final["status"] == "finished"
            assert len(final["result"]["recommendations"]) == 1
            assert final["result"]["coverage_summary"]["outcome"] == report["outcome"]
            assert await observed.get() == f"{review_id}:1"
            assert await observed.get() == f"{review_id}:2"
            replay = await api.post(base + "/reviews", headers=headers)
            assert replay.status_code == 202 and replay.headers["Location"] == location
            async with await aio_pika.connect(rabbit.url.unicode_string()) as connection:
                async with transport.open_review_publisher(connection, rabbit) as publisher:
                    message = ReviewJobMessage(
                        schema_version=1, review_id=review_id, dispatch_generation=2
                    )
                    assert await publisher.publish(message) == "confirmed"
            assert await observed.get() == f"{review_id}:2"
            stop.set()
        spans = sink.get_finished_spans()
        assert len({span.context.trace_id for span in spans}) == 1
        deliveries = [s for s in spans if s.name == "review.delivery"]
        attempts = [s for s in spans if s.name == "review.attempt"]
        assert [s.attributes["review.dispatch_generation"] for s in deliveries] == [1, 2, 2]
        assert [s.attributes["review.attempt_count"] for s in attempts] == [1, 2]
        assert len({s.context.span_id for s in attempts}) == 2
        assert [s.parent.span_id for s in attempts] == [s.context.span_id for s in deliveries[:2]]
        assert await read() == final and roles.verifications == 2
        rows = await pool.fetch(
            "SELECT review_id, attempt_count, dispatch_generation, model_requests_used "
            "FROM project_reviews"
        )
        assert [tuple(row) for row in rows] == [(review_id, 2, 2, 3)]
        assert await pool.fetchval("SELECT count(*) FROM project_review_outbox") == 0


def tool_reply(number, model, endpoint, tool, output):
    import httpx2

    return httpx2.Response(
        200,
        json={
            "id": f"synthetic-{number}",
            "created": 1,
            "object": "chat.completion",
            "model": model,
            "provider": endpoint,
            "usage": {"prompt_tokens": 128, "completion_tokens": 32, "total_tokens": 160},
            "choices": [
                {
                    "index": 0,
                    "finish_reason": "tool_calls",
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": f"tool-{number}",
                                "type": "function",
                                "function": {"name": tool, "arguments": json.dumps(output)},
                            }
                        ],
                    },
                }
            ],
        },
    )


def install_mock_router(monkeypatch, respond):
    import httpx2
    from project_review.infrastructure.agents import providers

    from agenticsec.bootstrap.project_review_settings import ReviewWorkerEnv

    monkeypatch.setitem(ReviewWorkerEnv.model_config, "env_file", None)
    original = providers.open_review_models

    def open_mock(config, *, api_keys):
        return original(
            config, api_keys=api_keys, transports={"openrouter": httpx2.MockTransport(respond)}
        )

    monkeypatch.setattr(providers, "open_review_models", open_mock)
    monkeypatch.setenv("OPENROUTER_API_KEY", uuid4().hex)


def worker_config():
    return json.dumps(
        {
            "models": {
                "evidence": {
                    "provider": "openrouter",
                    "model_id": "test/evidence",
                    "allowed_endpoints": ["evidence-host"],
                    "prompt_version": 3,
                },
                "recommendations": {
                    "provider": "openrouter",
                    "model_id": "test/writer",
                    "allowed_endpoints": ["writer-host"],
                    "prompt_version": 2,
                },
            },
            "max_groups": 1,
        }
    )


def require(condition: bool, invariant: str) -> None:
    if not condition:
        pytest.fail(invariant, pytrace=False)


PUBLIC_REASON = "The cited evidence supports the finding."


class ExcerptRouter:
    def __init__(self) -> None:
        self.inside = uuid4().hex
        self.outside = uuid4().hex
        self.calls = 0
        self.violation: str | None = None

    def check_private(self, text: str, channel: str) -> None:
        require(self.inside not in text and self.outside not in text, channel)

    def respond(self, request):
        import httpx2

        # The HTTP adapter runs in the consumer task. Report its invariant to the polling test.
        try:
            return self.reply(request)
        except pytest.fail.Exception as exc:
            self.violation = str(exc)
            return httpx2.Response(400, json={"error": {"message": "invalid fixture request"}})

    def reply(self, request):
        self.calls += 1
        require(str(request.url) == "https://openrouter.ai/api/v1/chat/completions", "router URL")
        raw = request.content.decode()
        require(self.outside not in raw, "out-of-range text reached a model")
        require(self.inside in raw, "missing source in role request")
        body = json.loads(raw)
        model = body["model"]
        verifier = self.calls == 1
        endpoint = "evidence-host" if verifier else "writer-host"
        require(model == ("test/evidence" if verifier else "test/writer"), "role model")
        require(
            body["provider"]
            == {
                "only": [endpoint],
                "allow_fallbacks": False,
                "data_collection": "deny",
                "require_parameters": True,
                "zdr": True,
            },
            "role routing policy",
        )
        metadata = json.loads(body["messages"][-1]["content"])
        (finding,) = metadata["findings"]
        require(
            finding["source_excerpt"]["text"] == "before\ncontext\n" + self.inside,
            "unexpected source window",
        )
        if verifier:
            tool = "submit_evidence_verdict"
            args = {
                "assessments": [
                    {
                        "ref": "f1",
                        "verdict": "supported",
                        "rationale": PUBLIC_REASON,
                        "excerpt_id": "e1",
                    }
                ]
            }
        else:
            require(
                self.calls == 2 and finding["verdict"]["rationale"] == PUBLIC_REASON,
                "writer needs verified finding",
            )
            tool = "submit_recommendation"
            args = {
                "recommendations": [
                    {
                        "finding_refs": ["f1"],
                        "excerpt_ids": ["e1"],
                        "priority": "low",
                        "action": "Review fixture",
                        "rationale": "Verified",
                    }
                ]
            }
        require([item["function"]["name"] for item in body["tools"]] == [tool], "role tools")
        return tool_reply(self.calls, model, endpoint, tool, args)

    def source(self):
        return f"{self.outside}\nbefore\ncontext\n{self.inside}\n".encode()


@pytest.mark.parametrize("authorized", [True, False])
async def test_review_uses_uploaded_snapshot(
    review_stack, review_config, authorized, tmp_path, monkeypatch, caplog
):
    pytest.importorskip("httpx2", reason="requires the project-review-llm extra")
    from agenticsec.bootstrap.project_review import run_llm_worker

    compose, owner, other = review_stack
    router = ExcerptRouter()
    install_mock_router(monkeypatch, router.respond)
    monkeypatch.setenv("AGENTICSEC_PROJECT_REVIEW_WORKER", worker_config())
    settings, rabbit = worker_connections(compose)
    if not authorized:
        settings = settings.model_copy(update={"snapshot_upload_grants": ()})
    root = tmp_path / "host-snapshots"
    root.mkdir()
    settings = settings.model_copy(update={"snapshot_root": root, "project_review": review_config})
    consumed = observe_deliveries(monkeypatch)
    caplog.set_level("INFO")
    async with (
        asyncpg.create_pool(settings.database_dsn.unicode_string(), min_size=1) as pool,
        stack_api(compose, owner) as api,
    ):
        assert await pool.fetchval(
            "SELECT array_agg(version ORDER BY version) FROM project_run_schema_migrations"
        ) == [1, 2, 3, 4, 5, 6, 7]
        source = router.source()
        snapshot = await upload_snapshot(api, {"src/demo.py": source})
        compose.run("cp", "--archive=false", "app:/var/lib/agenticsec/snapshots/.", str(root))
        run = await seed_finished_scan(
            pool,
            snapshot_id=snapshot.snapshot_id,
            profile_id="project-pilot",
            location=FileLocation(path="src/demo.py", start_line=4, end_line=4),
        )
        reviews = f"/api/v1/runs/{run}/reviews"
        headers = {"Idempotency-Key": "uploaded-review"}
        response = await api.post(reviews, headers=headers)
        require(response.status_code == 202, "review admission")
        location = response.headers["Location"]
        review_id = UUID(response.json()["review_id"])
        foreign = {"Authorization": f"Bearer {other}"}
        require((await api.get(location, headers=foreign)).status_code == 404, "foreign review GET")
        require(
            (await api.post(reviews, headers=headers | foreign)).status_code == 404,
            "foreign review POST",
        )

        async def read():
            if router.violation is not None:
                pytest.fail(router.violation, pytrace=False)
            reply = (await api.get(location)).raise_for_status()
            router.check_private(reply.text, "source marker in review HTTP")
            return reply.json()

        async def persisted():
            payload = await pool.fetchval(
                "SELECT result::text FROM project_reviews WHERE review_id=$1", review_id
            )
            require(payload is not None, "missing stored review")
            router.check_private(payload, "source marker in stored review")
            return json.loads(payload)

        stop = asyncio.Event()
        async with asyncio.timeout(60), asyncio.TaskGroup() as group:
            group.create_task(run_llm_worker(settings, rabbit, stop))
            final = await until(
                read, lambda row: row["status"] in ("finished", "failed"), "excerpt review"
            )
            require(await consumed.get() == f"{review_id}:1", "initial delivery acknowledged")
            if not authorized:
                require(
                    final["status"] == "failed"
                    and final["error_code"] == "review_project_denied"
                    and router.calls == 0,
                    "foreign project must be denied before model use",
                )
            else:
                require(
                    final["status"] == "finished" and router.calls == 2, "excerpt review finished"
                )
                result = await persisted()
                require(result == final["result"], "HTTP and stored review agree")
                require(result["scan"]["profile_id"] == "project-pilot", "pilot profile reviewed")
                require(
                    result["scan"]["snapshot_id"] == snapshot.snapshot_id,
                    "uploaded snapshot identity",
                )
                scan = (await api.get(f"/api/v1/runs/{run}/report")).raise_for_status().json()
                (execution,) = scan["results"]
                (finding,) = execution["findings"]
                expected_ref = {
                    "finding_id": finding["finding_id"],
                    "execution_id": execution["execution_id"],
                    "result_id": execution["result_id"],
                }
                require(result["schema_version"] == 2 and result["outcome"] == "completed", "v2")
                require(
                    [p["requested_model_id"] for p in result["role_provenance"]]
                    == ["test/evidence", "test/writer"],
                    "both configured models",
                )
                (batch,) = result["batches"]
                (verdict,) = batch["assessments"]
                require(
                    verdict["verdict"] == "supported"
                    and verdict["rationale"] == PUBLIC_REASON
                    and verdict["finding_ref"] == expected_ref
                    and verdict["excerpt_ref"]
                    == {
                        "finding_ref": expected_ref,
                        "path": "src/demo.py",
                        "start_line": 2,
                        "end_line": 4,
                    }
                    and result["recommendations"][0]["finding_refs"] == [expected_ref],
                    "saved public excerpt citation",
                )
                async with await aio_pika.connect(rabbit.url.unicode_string()) as connection:
                    async with transport.open_review_publisher(connection, rabbit) as publisher:
                        message = ReviewJobMessage(
                            schema_version=1, review_id=review_id, dispatch_generation=1
                        )
                        require(
                            await publisher.publish(message) == "confirmed", "duplicate publication"
                        )
                require(await consumed.get() == f"{review_id}:1", "duplicate delivery acknowledged")
                require(
                    router.calls == 2 and await persisted() == result and await read() == final,
                    "duplicate delivery changed finished review or called a model",
                )
            stop.set()
    router.check_private(caplog.text, "source marker in host logs")
    router.check_private(compose.run("logs", "--no-color"), "source marker in Compose logs")
