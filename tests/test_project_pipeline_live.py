"""Opt-in Project Scan integration tests with real PostgreSQL and RabbitMQ."""

import asyncio
import json
import os
import shutil
import subprocess
import tarfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from uuid import UUID, uuid4

import aio_pika
import asyncpg
import httpx
import pytest

from agenticsec.api.project_schemas import (
    CreateRunRequest,
    RunAccepted,
    RunReportResponse,
    RunStatusResponse,
    SnapshotReceipt,
)
from agenticsec.config import RabbitSettings
from agenticsec.infrastructure.rabbitmq.project_scan import open_publisher
from agenticsec.project_runs.jobs import WorkerPool
from agenticsec.project_runs.outbox import ProjectJobMessage

pytestmark = pytest.mark.skipif(
    os.environ.get("PROJECT_SCAN_TEST_DOCKER") != "1", reason="requires a dedicated Docker stack"
)

ROOT = Path(__file__).resolve().parents[1]
CODE = b"value = 1\n"
PROJECT = "live-ci"
SUBMIT = f"/api/v1/projects/{PROJECT}/runs"
CODE_WORKER = "project-worker-code"
CONFIG_WORKER = "project-worker-config"
SENDER = "project-sender"
TTL_MS = 6000


@dataclass
class Compose:
    docker: str
    project: str
    override: Path
    env: dict[str, str]

    def run(self, *args: str, deadline: int = 60) -> str:
        result = subprocess.run(  # noqa: S603 - fixed Docker commands for this test project.
            [
                self.docker,
                "compose",
                "--env-file",
                os.devnull,
                "-p",
                self.project,
                "-f",
                "docker-compose.yml",
                "-f",
                "compose.project-scan.yml",
                "-f",
                str(self.override),
                *args,
            ],
            cwd=ROOT,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=deadline,
        )
        assert result.returncode == 0, result.stderr[-3000:]
        return result.stdout.strip()

    def port(self, service: str, internal: int) -> int:
        host, port = self.run("port", service, str(internal)).rsplit(":", 1)
        assert host == "127.0.0.1"
        return int(port)


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    directory = tmp_path_factory.mktemp("project-pipeline")
    override = directory / "test.yml"
    # Docker allocates loopback ports. The named tmpfs volumes belong to this project
    # and stay mounted throughout worker and sender restarts.
    override.write_text(
        """
services:
  app:
    ports: !override ["127.0.0.1::8000"]
  postgres:
    ports: !override ["127.0.0.1::5432"]
  rabbitmq:
    ports: ["127.0.0.1::5672"]
  project-worker-code:
    restart: "no"
volumes:
  postgres-data:
    driver_opts: {type: tmpfs, device: tmpfs, o: "size=256m"}
  snapshot-data:
    driver_opts: {type: tmpfs, device: tmpfs, o: "size=32m,uid=10001,gid=10001,mode=0700"}
  project-rabbitmq-data:
    driver_opts: {type: tmpfs, device: tmpfs, o: "size=128m"}
""",
        encoding="utf-8",
    )
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("AGENTICSEC_", "PROJECT_SCAN_", "POSTGRES_", "COMPOSE_"))
    }
    owner, other = uuid4().hex, uuid4().hex
    env.update(
        POSTGRES_PASSWORD=uuid4().hex,
        AGENTICSEC_SNAPSHOT_UPLOAD_GRANTS=json.dumps(
            [
                {"project_id": project, "token_sha256": sha256(token.encode()).hexdigest()}
                for project, token in ((PROJECT, owner), ("another-project", other))
            ]
        ),
        AGENTICSEC_PROJECT_RABBITMQ_QUEUE_TTL_MS=str(TTL_MS),
        AGENTICSEC_PROJECT_PIPELINE__EXECUTION_LEASE_SECONDS="2",
        AGENTICSEC_PROJECT_PIPELINE__RENEW_INTERVAL_SECONDS="0.5",
    )
    docker = shutil.which("docker")
    assert docker, "PROJECT_SCAN_TEST_DOCKER=1 requires Docker Compose"
    compose = Compose(docker, f"scan-live-{uuid4().hex}", override, env)
    try:
        compose.run("up", "--build", "--wait", "--wait-timeout", "120", deadline=420)
        yield compose, owner, other
    finally:
        # Only app has a custom tag, derived from our unique Compose project name.
        compose.run("down", "--volumes", deadline=150)
        image = f"{compose.project}-project-scan:dev"
        images = _docker(docker, "image", "ls", "--quiet", image)
        if images:
            _docker(docker, "image", "rm", image)


def _docker(docker: str, *args: str) -> str:
    return subprocess.run(  # noqa: S603 - only inspect/remove the test-owned image tag.
        [docker, *args],
        check=True,
        timeout=30,
        text=True,
        capture_output=True,
    ).stdout.strip()


async def until[T](read: Callable[[], Awaitable[T]], ready: Callable[[T], bool], label: str) -> T:
    try:
        async with asyncio.timeout(35):
            while True:
                value = await read()
                if ready(value):
                    return value
                await asyncio.sleep(0.15)
    except TimeoutError:
        pytest.fail(f"Timed out waiting for {label}")


@dataclass
class Pipeline:
    compose: Compose
    api: httpx.AsyncClient
    db: asyncpg.Connection
    other: str
    snapshot: SnapshotReceipt

    def request(self) -> CreateRunRequest:
        return CreateRunRequest(
            snapshot_id=self.snapshot.snapshot_id,
            profile_id="foundation-smoke",
            profile_version=1,
            ci_run_id=uuid4().hex,
        )

    async def submit(self, request: CreateRunRequest) -> UUID:
        reply = await self.api.post(
            SUBMIT,
            headers={"Idempotency-Key": request.ci_run_id},
            json=request.model_dump(mode="json"),
        )
        assert reply.status_code == 202, reply.text
        receipt = RunAccepted.model_validate_json(reply.content)
        assert receipt.status == "pending_dispatch"
        assert reply.headers["location"] == f"/api/v1/runs/{receipt.run_id}"
        return receipt.run_id

    async def status(self, run: UUID) -> RunStatusResponse:
        reply = await self.api.get(f"/api/v1/runs/{run}")
        return RunStatusResponse.model_validate_json(reply.raise_for_status().content)

    async def report(self, run: UUID) -> RunReportResponse:
        await until(lambda: self.status(run), lambda s: s.status == "finished", "finished run")
        reply = await self.api.get(f"/api/v1/runs/{run}/report")
        return RunReportResponse.model_validate_json(reply.raise_for_status().content)


@pytest.fixture
async def pipeline(stack):
    compose, owner, other = stack
    db = await asyncpg.connect(
        host="127.0.0.1",
        port=compose.port("postgres", 5432),
        user="agenticsec",
        password=compose.env["POSTGRES_PASSWORD"],
        database="agenticsec",
        timeout=5,
        command_timeout=5,
    )
    try:
        async with httpx.AsyncClient(
            base_url=f"http://127.0.0.1:{compose.port('app', 8000)}",
            headers={"Authorization": f"Bearer {owner}"},
            trust_env=False,
            timeout=5,
        ) as api:
            archive = BytesIO()
            with tarfile.open(fileobj=archive, mode="w:gz", format=tarfile.USTAR_FORMAT) as tar:
                for name, data in (("app.py", CODE), ("settings.yaml", b"enabled: true\n")):
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    tar.addfile(info, BytesIO(data))
            blob = archive.getvalue()
            metadata = {
                "repository_id": PROJECT,
                "revision": "a" * 40,
                "archive_sha256": sha256(blob).hexdigest(),
            }
            upload = await api.post(
                f"/api/v1/projects/{PROJECT}/snapshots",
                files={
                    "archive": ("source.tar.gz", blob, "application/gzip"),
                    "metadata": ("metadata.json", json.dumps(metadata), "application/json"),
                },
            )
            receipt = SnapshotReceipt.model_validate_json(upload.raise_for_status().content)
            yield Pipeline(compose, api, db, other, receipt)
    finally:
        await db.close(timeout=5)


def check_completed(report: RunReportResponse):
    assert report.outcome == "completed"
    assert [(r.analyzer_key, r.outcome, r.coverage.checked) for r in report.results] == [
        ("foundation.code", "completed", 1),
        ("foundation.config", "completed", 1),
    ]


async def test_ci_submission_and_replay(pipeline):
    request = pipeline.request()
    run = await pipeline.submit(request)
    report = await pipeline.report(run)
    assert report.run_id == run and report.snapshot_id == request.snapshot_id
    check_completed(report)
    pools = await pipeline.db.fetch(
        "SELECT worker_pool FROM analyzer_executions WHERE run_id=$1 ORDER BY plan_order", run
    )
    assert [r["worker_pool"] for r in pools] == ["code", "config"]
    assert await pipeline.submit(request) == run


async def test_sender_drains_preexisting_outbox_after_restart(pipeline):
    stack = pipeline.compose
    stack.run("stop", SENDER)
    try:
        run = await pipeline.submit(pipeline.request())
        assert (await pipeline.status(run)).status == "pending_dispatch"
        rows = await pipeline.db.fetch(
            """SELECT o.worker_pool, o.publish_count FROM project_scan_outbox o
               JOIN analyzer_executions e ON e.id=o.execution_id
               WHERE e.run_id=$1 AND o.closed_at IS NULL ORDER BY e.plan_order""",
            run,
        )
        assert [tuple(row) for row in rows] == [("code", 0), ("config", 0)]
    finally:
        stack.run("start", SENDER)
    check_completed(await pipeline.report(run))


async def test_duplicate_envelope_preserves_final_attempt_and_result(pipeline):
    run = await pipeline.submit(pipeline.request())
    initial = await pipeline.report(run)
    check_completed(initial)
    code = initial.results[0]
    generation = await pipeline.db.fetchval(
        "SELECT dispatch_generation FROM analyzer_executions WHERE id=$1", code.execution_id
    )
    envelope = ProjectJobMessage(execution_id=code.execution_id, dispatch_generation=generation)
    port = pipeline.compose.port("rabbitmq", 5672)
    settings = RabbitSettings(
        url=f"amqp://scan:scan-dev@127.0.0.1:{port}/project-scan",
        queue_ttl_ms=TTL_MS,
        _env_file=None,
    )
    async with asyncio.timeout(10), await aio_pika.connect(str(settings.url)) as connection:
        async with open_publisher(connection, settings) as publisher:
            assert await publisher.publish(envelope, worker_pool=WorkerPool.code) == "confirmed"
    # The next code job is a FIFO barrier on the same queue, with one consumer and prefetch=1.
    check_completed(await pipeline.report(await pipeline.submit(pipeline.request())))
    assert (await pipeline.report(run)).results == initial.results
    attempts = await pipeline.db.fetch(
        """SELECT a.id, a.result_id, e.final_attempt_id FROM analyzer_attempts a
           JOIN analyzer_executions e ON e.id=a.execution_id WHERE e.id=$1""",
        code.execution_id,
    )
    assert [tuple(row) for row in attempts] == [(code.attempt_id, code.result_id, code.attempt_id)]


async def test_worker_crash_after_claim_recovers_on_redelivery(pipeline):
    stack = pipeline.compose
    # A FIFO temporarily holds the real code worker in its first blob read after claim.
    # The original bytes and digest are restored before the replacement worker starts.
    project_key = sha256(PROJECT.encode()).hexdigest()
    blob = f"/var/lib/agenticsec/snapshots/{project_key}/blobs/{sha256(CODE).hexdigest()}"
    stack.run(
        "exec",
        "-T",
        "app",
        "python",
        "-c",
        "import os,sys; p=sys.argv[1]; os.rename(p,p+'.saved'); os.mkfifo(p)",
        blob,
    )
    try:
        run = await pipeline.submit(pipeline.request())
        status = await until(
            lambda: pipeline.status(run),
            lambda s: any(e.step_key == "code" and e.status == "running" for e in s.executions),
            "committed code claim",
        )
        code = next(e.execution_id for e in status.executions if e.step_key == "code")
        first = await pipeline.db.fetchrow(
            """SELECT id,result_id FROM analyzer_attempts WHERE execution_id=$1
               AND number=1 AND status='running' AND result IS NULL""",
            code,
        )
        assert first is not None
        stack.run("kill", "-s", "SIGKILL", CODE_WORKER)
    finally:
        stack.run(
            "exec",
            "-T",
            "app",
            "python",
            "-c",
            "import os,sys; p=sys.argv[1]; os.replace(p+'.saved',p)",
            blob,
        )
        stack.run("start", CODE_WORKER)

    report = await pipeline.report(run)
    check_completed(report)
    final = report.results[0]
    attempts = await pipeline.db.fetch(
        """SELECT id,result_id,status,error_code FROM analyzer_attempts
           WHERE execution_id=$1 ORDER BY number""",
        code,
    )
    assert [tuple(row) for row in attempts] == [
        (first["id"], first["result_id"], "failed", "lease_expired"),
        (final.attempt_id, final.result_id, "succeeded", None),
    ]
    assert final.execution_id == code and final.result_id != first["result_id"]


async def test_stopped_config_pool_expires_to_dlq_while_code_completes(pipeline):
    stack = pipeline.compose
    stack.run("stop", CONFIG_WORKER)
    try:
        run = await pipeline.submit(pipeline.request())
        await until(
            lambda: pipeline.status(run),
            lambda s: any(e.step_key == "config" and e.status == "queued" for e in s.executions),
            "confirmed config delivery",
        )
        report = await pipeline.report(run)
        assert report.outcome == "partial"
        assert [(r.analyzer_key, r.outcome, r.reason_code) for r in report.results] == [
            ("foundation.code", "completed", None),
            ("foundation.config", "failed", "dead_letter"),
        ]
    finally:
        stack.run("start", CONFIG_WORKER)


async def test_other_project_cannot_read_status_or_report(pipeline):
    run = await pipeline.submit(pipeline.request())
    check_completed(await pipeline.report(run))
    headers = {"Authorization": f"Bearer {pipeline.other}"}
    for suffix in ("", "/report"):
        foreign = await pipeline.api.get(f"/api/v1/runs/{run}{suffix}", headers=headers)
        missing = await pipeline.api.get(f"/api/v1/runs/{uuid4()}{suffix}", headers=headers)
        assert foreign.status_code == missing.status_code == 404
        assert foreign.json() == missing.json() == {"code": "run_not_found"}
