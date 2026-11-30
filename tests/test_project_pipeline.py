import asyncio
import signal
from contextlib import asynccontextmanager
from hashlib import sha256
from unittest.mock import AsyncMock, MagicMock

import pytest
from pydantic import ValidationError

from agenticsec.bootstrap import project_pipeline as pipeline
from agenticsec.config import ProjectPipelineSettings, RabbitSettings, Settings
from agenticsec.project_inputs.store import SnapshotNotFoundError
from agenticsec.project_runs.jobs import WorkerPool
from agenticsec.services.project_access import ProjectUploadGrant
from tests.fakes import DATABASE_DSN


@pytest.mark.parametrize(
    "values",
    [
        {"code_capacity": -1},
        {"secret_capacity": -1},
        {"dependencies_capacity": 2**31},
        {"image_capacity": -1},
        {"execution_lease_seconds": 5, "renew_interval_seconds": 5},
        {"outbox_lease_seconds": 0},
        {"dispatch_timeout_seconds": "inf"},
        {"shutdown_grace_seconds": 61},
    ],
)
def test_pipeline_rejects_invalid_limits_and_deadlines(values):
    with pytest.raises(ValidationError):
        ProjectPipelineSettings(**values)


@pytest.mark.parametrize(
    "overrides",
    [
        {"url": "http://localhost/"},
        {"url": "amqp:///"},
        {"management_url": "http://localhost/private"},
        {"prefetch": 0},
        {"queue_ttl_ms": 0},
        {"confirm_timeout": -1},
    ],
)
def test_broker_rejects_invalid_addresses_and_limits(overrides):
    with pytest.raises(ValidationError):
        RabbitSettings(_env_file=None, **({"url": "amqp://localhost/"} | overrides))


@pytest.mark.parametrize(
    "argv", [("sender",), ("worker", "--pool", "config"), ("dlq",), ("topology",)]
)
def test_cli_wires_selected_role(monkeypatch, argv):
    monkeypatch.setenv("AGENTICSEC_DATABASE_DSN", DATABASE_DSN)
    monkeypatch.setenv("AGENTICSEC_PROJECT_RABBITMQ_URL", "amqp://localhost/")
    monkeypatch.setenv("AGENTICSEC_PROJECT_PIPELINE__CODE_CAPACITY", "7")
    runner = AsyncMock()
    monkeypatch.setattr(pipeline, f"run_{argv[0]}", runner)
    assert pipeline.main(argv) == 0
    settings, rabbit, stop = runner.await_args.args
    assert settings.project_pipeline.code_capacity == 7
    assert rabbit.url.host == "localhost"
    assert not stop.is_set()
    if argv[0] == "worker":
        assert runner.await_args.kwargs["worker_pool"] is WorkerPool.config
    else:
        assert runner.await_args.kwargs == {}


def test_cli_rejects_unknown_worker_pool():
    with pytest.raises(SystemExit) as failure:
        pipeline.main(["worker", "--pool", "unknown"])
    assert failure.value.code == 2


@pytest.mark.parametrize("pool", [WorkerPool.secret, WorkerPool.dependencies, WorkerPool.image])
def test_cli_reports_missing_adapter_without_opening_resources(monkeypatch, capsys, pool):
    monkeypatch.setenv("AGENTICSEC_DATABASE_DSN", DATABASE_DSN)
    monkeypatch.setenv("AGENTICSEC_PROJECT_RABBITMQ_URL", "amqp://localhost/")
    database, broker = MagicMock(), MagicMock()
    monkeypatch.setattr(pipeline, "_database", database)
    monkeypatch.setattr(pipeline, "_broker", broker)

    assert pipeline.main(["worker", "--pool", pool.value]) == 1
    assert f"No analyzer adapter is configured for Project Scan worker pool '{pool}'." in (
        capsys.readouterr().err
    )
    database.assert_not_called()
    broker.assert_not_called()


@pytest.mark.parametrize("complete", [True, False])
async def test_sigterm_stops_intake_and_limits_drain(monkeypatch, complete):
    loop = asyncio.get_running_loop()
    install, remove = MagicMock(), MagicMock()
    monkeypatch.setattr(loop, "add_signal_handler", install)
    monkeypatch.setattr(loop, "remove_signal_handler", remove)
    finished, cancelled = asyncio.Event(), asyncio.Event()

    async def run(stop):
        _sig, handler = install.call_args_list[0].args
        handler()
        await stop.wait()
        try:
            if not complete:
                await asyncio.Future()
            finished.set()
        finally:
            cancelled.set()

    async with asyncio.timeout(2):
        await pipeline._serve(run, 0.01)
    assert install.call_args_list[0].args[0] == signal.SIGTERM
    assert finished.is_set() == complete
    assert cancelled.is_set()
    assert remove.call_count == 2


async def test_worker_uses_configured_projects_and_releases_resources(tmp_path, monkeypatch):
    pool, connection = AsyncMock(), AsyncMock()
    monkeypatch.setattr(pipeline.asyncpg, "create_pool", AsyncMock(return_value=pool))
    monkeypatch.setattr(pipeline.aio_pika, "connect_robust", AsyncMock(return_value=connection))
    configured = Settings(
        database_dsn=DATABASE_DSN,
        snapshot_root=tmp_path,
        snapshot_upload_grants=(
            ProjectUploadGrant(project_id="demo", token_sha256=sha256(b"fixture").hexdigest()),
        ),
    )
    reader_class = pipeline.LocalSnapshotReader
    readers = []

    def reader(root, projects):
        assert projects == {"demo"}
        snapshots = reader_class(root, projects)
        readers.append(snapshots)
        return snapshots

    monkeypatch.setattr(pipeline, "LocalSnapshotReader", reader)
    handler = AsyncMock()
    monkeypatch.setattr(pipeline, "consume_worker", handler)
    stop = asyncio.Event()
    rabbit = RabbitSettings(url="amqp://localhost/", _env_file=None)
    await pipeline.run_worker(configured, rabbit, stop, worker_pool=WorkerPool.config)
    handler.assert_awaited_once()
    assert handler.await_args.args[:3] == (connection, rabbit, WorkerPool.config)
    assert handler.await_args.kwargs == {"stop": stop}
    with pytest.raises(SnapshotNotFoundError):
        await readers[0].open("other", "b" * 64)
    pool.close.assert_awaited_once()
    connection.close.assert_awaited_once()


async def test_sender_settles_with_shared_budget_and_closes_resources(monkeypatch):
    pool, connection, publisher = AsyncMock(), AsyncMock(), AsyncMock()
    monkeypatch.setattr(pipeline.asyncpg, "create_pool", AsyncMock(return_value=pool))
    monkeypatch.setattr(pipeline.aio_pika, "connect_robust", AsyncMock(return_value=connection))
    configured = Settings(database_dsn=DATABASE_DSN)
    rabbit = RabbitSettings(url="amqp://localhost/", max_attempts=6, _env_file=None)
    stop = asyncio.Event()
    store = MagicMock()
    monkeypatch.setattr(pipeline, "PostgresOutboxStore", store)

    @asynccontextmanager
    async def open_publisher(broker, settings):
        assert (broker, settings) == (connection, rabbit)
        stop.set()
        yield publisher

    monkeypatch.setattr(pipeline, "open_publisher", open_publisher)
    await pipeline.run_sender(configured, rabbit, stop)
    assert store.call_args.kwargs["max_attempts"] == 6
    publisher.publish.assert_not_awaited()
    pool.close.assert_awaited_once()
    connection.close.assert_awaited_once()
