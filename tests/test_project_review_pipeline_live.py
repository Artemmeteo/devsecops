import asyncio
import json
import os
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
from tests.test_project_pipeline_live import PROJECT, ROOT, project_scan_stack, stack_api, until
from tests.test_project_runs_postgres import completed, make_submission

pytestmark = pytest.mark.skipif(
    os.getenv("PROJECT_REVIEW_TEST_DOCKER") != "1",
    reason="requires a dedicated review Docker stack",
)


@pytest.fixture
def review_stack(tmp_path):
    with project_scan_stack(
        tmp_path,
        pools=(WorkerPool.code, WorkerPool.config),
        additional_files=(ROOT / "compose.project-review.yml",),
        environment={
            "AGENTICSEC_PROJECT_REVIEW": "{}",
            "AGENTICSEC_FOUNDATION_SMOKE_ENABLED": "true",
        },
    ) as (compose, owner, _):
        compose.run("stop", "project-sender")
        yield compose, owner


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


async def seed_finished_scan(pool):
    window = timedelta(minutes=1)
    request = make_submission(WorkerPool.code, project=PROJECT)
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
        location=FileLocation(path="src/demo.py"),
    )
    result = completed(claim).model_copy(update={"findings": (finding,)})
    assert await store.complete(execution_id, claim.lease_token, result) == "finished"
    return request.plan.run_id


async def test_review_retry_and_duplicate_keep_one_result(review_stack, monkeypatch):
    compose, owner = review_stack
    password = compose.env["POSTGRES_PASSWORD"]
    dsn = (
        f"postgresql://agenticsec:{password}@127.0.0.1:{compose.port('postgres', 5432)}/agenticsec"
    )
    settings = Settings(database_dsn=dsn, project_review=ProjectReviewSettings(), _env_file=None)
    rabbit = RabbitSettings(
        url=f"amqp://scan:scan-dev@127.0.0.1:{compose.port('rabbitmq', 5672)}/project-scan",
        queue_ttl_ms=int(compose.env["AGENTICSEC_PROJECT_RABBITMQ_QUEUE_TTL_MS"]),
        _env_file=None,
    )
    roles = Roles()
    stop = asyncio.Event()
    observed = asyncio.Queue()
    consume = transport.consume_delivery

    async def observe(delivery, handler, settings):
        await consume(delivery, handler, settings)
        observed.put_nowait(delivery.message_id)

    monkeypatch.setattr(transport, "consume_delivery", observe)
    async with asyncpg.create_pool(dsn, min_size=1) as pool, stack_api(compose, owner) as api:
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

        async with asyncio.timeout(50), asyncio.TaskGroup() as group:
            group.create_task(
                run_worker(settings, rabbit, stop, workflow=ReviewWorkflow(roles, roles, 1))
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
        assert await read() == final and roles.verifications == 2
        rows = await pool.fetch(
            "SELECT review_id, attempt_count, dispatch_generation FROM project_reviews"
        )
        assert [tuple(row) for row in rows] == [(review_id, 2, 2)]
        assert await pool.fetchval("SELECT count(*) FROM project_review_outbox") == 0


async def test_llm_worker_uses_both_configured_models_and_stores_provenance(
    review_stack, monkeypatch
):
    httpx2 = pytest.importorskip("httpx2", reason="requires the project-review-llm extra")
    from project_review.infrastructure.pydantic_ai import providers

    from agenticsec.bootstrap.project_review import run_llm_worker

    compose, owner = review_stack
    password = compose.env["POSTGRES_PASSWORD"]
    dsn = (
        f"postgresql://agenticsec:{password}@127.0.0.1:{compose.port('postgres', 5432)}/agenticsec"
    )
    settings = Settings(database_dsn=dsn, project_review=ProjectReviewSettings(), _env_file=None)
    rabbit = RabbitSettings(
        url=f"amqp://scan:scan-dev@127.0.0.1:{compose.port('rabbitmq', 5672)}/project-scan",
        queue_ttl_ms=int(compose.env["AGENTICSEC_PROJECT_RABBITMQ_QUEUE_TTL_MS"]),
        _env_file=None,
    )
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
        return httpx2.Response(
            200,
            json={
                "id": f"synthetic-{len(calls)}",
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
                                    "id": f"tool-{len(calls)}",
                                    "type": "function",
                                    "function": {"name": tool, "arguments": json.dumps(output)},
                                }
                            ],
                        },
                    }
                ],
            },
        )

    original = providers.open_review_models

    def open_mock(config):
        return original(config, transports={"openrouter": httpx2.MockTransport(respond)})

    def role(model, endpoint):
        return {
            "provider": "openrouter",
            "model_id": model,
            "allowed_endpoints": [endpoint],
            "prompt_version": 1,
        }

    monkeypatch.setattr(providers, "open_review_models", open_mock)
    monkeypatch.setenv("OPENROUTER_API_KEY", "synthetic")
    async with asyncpg.create_pool(dsn, min_size=1) as pool, stack_api(compose, owner) as api:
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
