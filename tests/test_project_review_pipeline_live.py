import asyncio
import json
import os
from contextlib import AsyncExitStack
from datetime import timedelta
from uuid import UUID, uuid4

import aio_pika
import asyncpg
import pytest
from project_review.application.errors import TransientRoleError
from project_review.application.workflow import ReviewWorkflow
from project_review.models import EvidenceVerdict, Recommendation, ReviewResult, RoleProvenance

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
        role=role, prompt_version=1, provider="openrouter", requested_model_id="synthetic"
    )


class Roles:
    def __init__(self):
        self.verifications = 0

    async def verify(self, group, excerpts):
        assert excerpts is None
        self.verifications += 1
        if self.verifications == 1:
            raise TransientRoleError()
        return EvidenceVerdict(
            group_id=group.group_id,
            verdict="supported",
            rationale="Synthetic evidence",
            finding_refs=group.source_refs,
        ), provenance("evidence_verifier")

    async def recommend(self, verdict, findings, coverage):
        return Recommendation(
            group_id=verdict.group_id,
            action="Review",
            priority="low",
            rationale="Synthetic",
            finding_refs=verdict.finding_refs,
        ), provenance("recommendation_writer")


async def seed_finished_scan(
    pool: asyncpg.Pool, *, snapshot_id: str | None = None, location: FileLocation | None = None
) -> UUID:
    window = timedelta(minutes=1)
    request = make_submission(WorkerPool.code, project=PROJECT)
    if snapshot_id is not None:
        jobs = tuple(
            job.model_copy(update={"snapshot_id": snapshot_id}) for job in request.plan.jobs
        )
        plan = request.plan.model_copy(update={"snapshot_id": snapshot_id, "jobs": jobs})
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
        location=location or FileLocation(path="src/demo.py"),
    )
    result = completed(claim).model_copy(update={"findings": (finding,)})
    assert await store.complete(execution_id, claim.lease_token, result) == "finished"
    return request.plan.run_id


def worker_connections(compose):
    password = compose.env["POSTGRES_PASSWORD"]
    dsn = (
        f"postgresql://agenticsec:{password}@127.0.0.1:{compose.port('postgres', 5432)}/agenticsec"
    )
    settings = Settings(database_dsn=dsn, project_review=ProjectReviewSettings(), _env_file=None)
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
                    workflow=ReviewWorkflow(roles, roles, 1, telemetry=telemetry),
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
            "SELECT review_id, attempt_count, dispatch_generation FROM project_reviews"
        )
        assert [tuple(row) for row in rows] == [(review_id, 2, 2)]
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
    from project_review.infrastructure.pydantic_ai import providers

    original = providers.open_review_models

    def open_mock(config):
        return original(config, transports={"openrouter": httpx2.MockTransport(respond)})

    monkeypatch.setattr(providers, "open_review_models", open_mock)
    monkeypatch.setenv("OPENROUTER_API_KEY", uuid4().hex)


def role(model, endpoint):
    return {
        "provider": "openrouter",
        "model_id": model,
        "allowed_endpoints": [endpoint],
        "prompt_version": 1,
    }


async def test_llm_worker_uses_both_configured_models_and_stores_provenance(
    review_stack, monkeypatch
):
    pytest.importorskip("httpx2", reason="requires the project-review-llm extra")

    from agenticsec.bootstrap.project_review import run_llm_worker

    compose, owner, _ = review_stack
    settings, rabbit = worker_connections(compose)
    evidence, writer = "test/evidence", "test/writer"
    calls = []

    def respond(request):
        assert str(request.url) == "https://openrouter.ai/api/v1/chat/completions"
        body = json.loads(request.content)
        model = body["model"]
        calls.append(model)
        endpoint = "evidence-host" if model == evidence else "writer-host"
        assert body["provider"]["only"] == [endpoint]
        assert body["provider"]["data_collection"] == "deny"
        tools = {item["function"]["name"] for item in body["tools"]}
        if model == evidence and not any(message["role"] == "tool" for message in body["messages"]):
            assert tools == {"get_finding", "submit_evidence_verdict"}
            tool, output = "get_finding", {"ref": "f1"}
        elif model == evidence:
            tool, output = (
                "submit_evidence_verdict",
                {
                    "finding_refs": ["f1"],
                    "verdict": "supported",
                    "rationale": "Synthetic evidence",
                },
            )
        else:
            assert model == writer and tools == {"submit_recommendation"}
            tool, output = (
                "submit_recommendation",
                {
                    "finding_refs": ["f1"],
                    "priority": "low",
                    "action": "Review configuration",
                    "rationale": "Synthetic recommendation",
                },
            )
        return tool_reply(len(calls), model, endpoint, tool, output)

    install_mock_router(monkeypatch, respond)
    async with (
        asyncpg.create_pool(settings.database_dsn.unicode_string(), min_size=1) as pool,
        stack_api(compose, owner) as api,
    ):
        run_id = await seed_finished_scan(pool)
        for allowed in ([], [PROJECT]):
            monkeypatch.setenv(
                "AGENTICSEC_PROJECT_REVIEW_WORKER",
                json.dumps(
                    {
                        "models": {
                            "evidence": role(evidence, "evidence-host"),
                            "recommendations": role(writer, "writer-host"),
                        },
                        "allowed_projects": allowed,
                        "max_groups": 1,
                    }
                ),
            )
            submitted = await api.post(
                f"/api/v1/runs/{run_id}/reviews", headers={"Idempotency-Key": f"llm-{len(allowed)}"}
            )
            location = submitted.raise_for_status().headers["Location"]

            async def read(location=location):
                return (await api.get(location)).raise_for_status().json()

            stop = asyncio.Event()
            async with asyncio.timeout(45), asyncio.TaskGroup() as group:
                group.create_task(run_llm_worker(settings, rabbit, stop))
                final = await until(
                    read, lambda row: row["status"] in ("finished", "failed"), "review"
                )
                stop.set()
            if not allowed:
                assert final["status"] == "failed"
                assert final["error_code"] == "review_metadata_denied"
                assert calls == []
            else:
                assert final["status"] == "finished"
                result = ReviewResult.model_validate_json(json.dumps(final["result"]))
                assert len(result.verdicts) == len(result.recommendations) == 1
                assert [
                    (p.role, p.requested_model_id, p.reported_model_id)
                    for p in result.role_provenance
                ] == [
                    ("evidence_verifier", evidence, evidence),
                    ("recommendation_writer", writer, writer),
                ]
                assert calls == [evidence, evidence, writer]


def require(condition: bool, invariant: str) -> None:
    if not condition:
        pytest.fail(invariant, pytrace=False)


EXCERPT_CONFIG = ProjectReviewSettings.model_validate(
    {
        "excerpt_grants": [
            {
                "project_id": PROJECT,
                "provider": "openrouter",
                "model_id": "test/evidence",
                "allowed_endpoints": ["evidence-host"],
            }
        ]
    }
)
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
        require(
            (self.inside in raw) == (self.calls == 3), "excerpt visible outside verifier tool reply"
        )
        body = json.loads(raw)
        model = body["model"]
        verifier = self.calls <= 3
        endpoint = "evidence-host" if verifier else "writer-host"
        require(model == ("test/evidence" if verifier else "test/writer"), "role model")
        route = body["provider"]
        require(
            route.get("only") == [endpoint]
            and route.get("allow_fallbacks") is False
            and route.get("data_collection") == "deny",
            "role routing policy",
        )
        tools = {item["function"]["name"] for item in body["tools"]}
        messages = body["messages"]
        if verifier:
            require(route.get("zdr") is True, "excerpt verifier requires ZDR")
            require(
                tools == {"get_finding", "read_excerpt", "submit_evidence_verdict"},
                "verifier tools",
            )
        if self.calls == 1:
            tool, args = "get_finding", {"ref": "f1"}
        elif self.calls == 2:
            require(
                messages[-1]["role"] == "tool" and "src/demo.py" in messages[-1]["content"],
                "get_finding returned uploaded file metadata",
            )
            tool, args = "read_excerpt", {"ref": "f1", "start_line": 2, "end_line": 2}
        elif self.calls == 3:
            require(
                messages[-1]["role"] == "tool"
                and json.loads(messages[-1]["content"]) == {"ref": "e1", "text": self.inside},
                "issued excerpt matches uploaded line",
            )
            tool, args = (
                "submit_evidence_verdict",
                {
                    "finding_refs": ["f1"],
                    "verdict": "supported",
                    "rationale_code": "evidence_supports",
                    "excerpt_refs": ["e1"],
                },
            )
        else:
            require(
                self.calls == 4 and tools == {"submit_recommendation"},
                "writer tools and call count",
            )
            metadata = json.loads(messages[-1]["content"])
            require(
                metadata.get("verdict") == {"verdict": "supported", "rationale": PUBLIC_REASON}
                and metadata["findings"][0]["location"]
                == {"kind": "file", "path": "src/demo.py", "start_line": 2, "end_line": 2},
                "writer received public verdict and finding metadata",
            )
            tool, args = (
                "submit_recommendation",
                {
                    "finding_refs": ["f1"],
                    "priority": "low",
                    "action": "Review fixture",
                    "rationale": "Verified",
                },
            )
        return tool_reply(self.calls, model, endpoint, tool, args)


@pytest.mark.parametrize("review_config", [EXCERPT_CONFIG], ids=["granted"])
@pytest.mark.parametrize(
    "mismatch", [None, "model", "route"], ids=["approved", "wrong-model", "wrong-route"]
)
async def test_review_approved_excerpts_uses_uploaded_snapshot(
    review_stack, review_config, mismatch, tmp_path, monkeypatch, caplog
):
    pytest.importorskip("httpx2", reason="requires the project-review-llm extra")
    from agenticsec.bootstrap.project_review import run_llm_worker

    compose, owner, other = review_stack
    router = ExcerptRouter()
    install_mock_router(monkeypatch, router.respond)
    verifier = role(
        "test/other" if mismatch == "model" else "test/evidence",
        "other-host" if mismatch == "route" else "evidence-host",
    )
    monkeypatch.setenv(
        "AGENTICSEC_PROJECT_REVIEW_WORKER",
        json.dumps(
            {
                "models": {
                    "evidence": verifier,
                    "recommendations": role("test/writer", "writer-host"),
                },
                "allowed_projects": [PROJECT],
                "max_groups": 1,
            }
        ),
    )
    settings, rabbit = worker_connections(compose)
    root = tmp_path / "host-snapshots"
    root.mkdir()
    settings = settings.model_copy(update={"snapshot_root": root, "project_review": review_config})
    consumed = observe_deliveries(monkeypatch)
    caplog.set_level("INFO")
    async with (
        asyncpg.create_pool(settings.database_dsn.unicode_string(), min_size=1) as pool,
        stack_api(compose, owner) as api,
    ):
        source = f"{router.outside}\n{router.inside}\n".encode()
        snapshot = await upload_snapshot(api, {"src/demo.py": source})
        compose.run("cp", "--archive=false", "app:/var/lib/agenticsec/snapshots/.", str(root))
        run = await seed_finished_scan(
            pool,
            snapshot_id=snapshot.snapshot_id,
            location=FileLocation(path="src/demo.py", start_line=2, end_line=2),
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
        mode = await pool.fetchval(
            "SELECT data_mode FROM project_reviews WHERE review_id=$1", review_id
        )
        require(mode == "approved_excerpts", "persisted excerpt data mode")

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
            if mismatch is not None:
                require(
                    final["status"] == "failed"
                    and final["error_code"] == "review_excerpts_denied"
                    and router.calls == 0,
                    "mismatched excerpt grant must deny before model use",
                )
            else:
                require(
                    final["status"] == "finished" and router.calls == 4, "excerpt review finished"
                )
                result = await persisted()
                require(result == final["result"], "HTTP and stored review agree")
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
                require(len(result["verdicts"]) == 1, "one verdict for the uploaded finding")
                verdict = result["verdicts"][0]
                require(
                    verdict["verdict"] == "supported"
                    and verdict["rationale"] == PUBLIC_REASON
                    and verdict["finding_refs"] == [expected_ref]
                    and verdict["excerpt_refs"]
                    == [
                        {
                            "finding_ref": expected_ref,
                            "path": "src/demo.py",
                            "start_line": 2,
                            "end_line": 2,
                        }
                    ],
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
                    router.calls == 4 and await persisted() == result and await read() == final,
                    "duplicate delivery changed finished review or called a model",
                )
            stop.set()
    router.check_private(caplog.text, "source marker in host logs")
    router.check_private(compose.run("logs", "--no-color"), "source marker in Compose logs")
