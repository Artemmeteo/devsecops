import asyncio
import builtins
import json
import re
import signal
from contextlib import asynccontextmanager
from hashlib import sha256
from unittest.mock import AsyncMock, MagicMock, Mock

import pytest
from pydantic import ValidationError

from agenticsec.bootstrap import project_pipeline as pipeline
from agenticsec.bootstrap.analyzer_catalog import AnalyzerCatalogError
from agenticsec.config import (
    ProjectPipelineSettings,
    RabbitSettings,
    Settings,
    SupplyChainRegistryGrant,
)
from agenticsec.project_inputs.store import SnapshotNotFoundError
from agenticsec.project_runs.jobs import WorkerPool
from agenticsec.project_runs.semgrep_profile import SEMGREP_STEP
from agenticsec.project_runs.supply_chain_profile import GRYPE_SBOM, TRIVY_IMAGE, TRIVY_LOCKFILES
from agenticsec.project_runs.trivy_profile import TRIVY_CONFIG_KEY
from agenticsec.services.project_access import ProjectUploadGrant
from tests.fakes import DATABASE_DSN


@pytest.mark.parametrize(
    ("profile_id", "worker_pool", "analyzer_key"),
    [
        ("supply-chain-pilot", WorkerPool.dependencies, TRIVY_LOCKFILES.analyzer_key),
        ("supply-chain-pilot", WorkerPool.image, TRIVY_IMAGE.analyzer_key),
        ("config-pilot", WorkerPool.config, TRIVY_CONFIG_KEY),
        ("code-pilot", WorkerPool.code, SEMGREP_STEP.analyzer_key),
    ],
)
async def test_worker_requires_selected_pool_keys_before_connecting(
    monkeypatch, tmp_path, profile_id, worker_pool, analyzer_key
):
    settings = Settings(
        database_dsn=DATABASE_DSN,
        snapshot_root=tmp_path,
        enabled_project_profiles=[{"profile_id": profile_id, "profile_version": 1}],
    )
    database, broker, consume = MagicMock(), MagicMock(), AsyncMock()
    monkeypatch.setattr(pipeline, "_database", database)
    monkeypatch.setattr(pipeline, "_broker", broker)
    monkeypatch.setattr(pipeline, "consume_worker", consume)
    with pytest.raises(
        pipeline.AnalyzerCatalogError, match=f"Missing required adapters.*{re.escape(analyzer_key)}"
    ):
        await pipeline.run_worker(
            settings,
            RabbitSettings(url="amqp://localhost/"),
            asyncio.Event(),
            worker_pool=worker_pool,
        )
    database.assert_not_called()
    broker.assert_not_called()
    consume.assert_not_called()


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


@pytest.fixture
def supply_chain_settings(tmp_path, monkeypatch):
    runtime = {
        "workspace": str(tmp_path / "jobs"),
        "scratch_root": str(tmp_path / "scratch"),
        "max_scratch_bytes": 1024,
        "binary_dir": str(tmp_path / "engines"),
        "launcher": str(tmp_path / "engines" / "offline"),
        "launcher_sha256": "a" * 64,
        "database_root": str(tmp_path / "release"),
        "database_manifest_sha256": "b" * 64,
        "max_age": "P5D",
        "limits": {"timeout_seconds": 60, "max_stdout_bytes": 4096, "max_stderr_bytes": 2048},
    }
    monkeypatch.setenv("AGENTICSEC_SUPPLY_CHAIN_DEPENDENCIES__RUNTIME", json.dumps(runtime))
    monkeypatch.setenv("AGENTICSEC_SUPPLY_CHAIN_IMAGE__RUNTIME", json.dumps(runtime))
    monkeypatch.setenv(
        "AGENTICSEC_SUPPLY_CHAIN_IMAGE__AUTHFILE", str(tmp_path / "auth" / "auth.json")
    )
    monkeypatch.setenv(
        "AGENTICSEC_SUPPLY_CHAIN_IMAGE__REGISTRY_GRANTS",
        '[{"project_id":"demo","registry":"registry.example","repository_prefix":"team"}]',
    )
    monkeypatch.setenv("AGENTICSEC_SUPPLY_CHAIN_IMAGE__TRANSFER_LIMITS__MAX_DESCRIPTORS", "128")
    return Settings(
        database_dsn=DATABASE_DSN,
        snapshot_root=tmp_path / "snapshots",
        enabled_project_profiles=[{"profile_id": "supply-chain-pilot", "profile_version": 1}],
        project_pipeline={"dependencies_capacity": 1, "image_capacity": 1},
    )


@pytest.mark.parametrize("pool", [WorkerPool.dependencies, WorkerPool.image])
async def test_supply_chain_worker_opens_only_its_pool_before_consumer(
    supply_chain_settings, monkeypatch, pool
):
    from agenticsec.bootstrap import supply_chain_worker

    fs, sbom, image = Mock(), Mock(), Mock()
    dependencies_factory = AsyncMock(return_value=(fs, sbom))
    image_factory = AsyncMock(return_value=image)
    monkeypatch.setattr(supply_chain_worker, "prepare_dependencies_worker", dependencies_factory)
    monkeypatch.setattr(supply_chain_worker, "prepare_image_worker", image_factory)
    worker = Mock()
    monkeypatch.setattr(pipeline, "ProjectWorker", worker)
    db, broker = AsyncMock(), AsyncMock()

    async def open_database(*args, **kwargs):
        selected = dependencies_factory if pool is WorkerPool.dependencies else image_factory
        selected.assert_awaited_once()
        return db

    monkeypatch.setattr(pipeline.asyncpg, "create_pool", open_database)
    monkeypatch.setattr(pipeline.aio_pika, "connect_robust", AsyncMock(return_value=broker))
    consume = AsyncMock()
    monkeypatch.setattr(pipeline, "consume_worker", consume)
    rabbit = RabbitSettings(url="amqp://localhost/", _env_file=None)
    stop = asyncio.Event()

    await pipeline.run_worker(supply_chain_settings, rabbit, stop, worker_pool=pool)

    consume.assert_awaited_once_with(broker, rabbit, pool, worker.return_value, stop=stop)
    if pool is WorkerPool.dependencies:
        assert worker.call_args.args[2] == {
            TRIVY_LOCKFILES.analyzer_key: fs,
            GRYPE_SBOM.analyzer_key: sbom,
        }
        runtime, workspace = dependencies_factory.await_args.args
        config = supply_chain_settings.supply_chain_dependencies
        assert workspace == config.workspace_limits
        image_factory.assert_not_awaited()
    else:
        assert worker.call_args.args[2] == {TRIVY_IMAGE.analyzer_key: image}
        runtime, authfile, grants = image_factory.await_args.args
        config = supply_chain_settings.supply_chain_image
        assert authfile == config.authfile
        assert image_factory.await_args.kwargs == {"transfer_limits": config.transfer_limits}
        assert config.transfer_limits.max_descriptors == 128
        assert [grant.model_dump() for grant in grants] == [
            grant.model_dump() for grant in config.registry_grants
        ]
        dependencies_factory.assert_not_awaited()
    assert runtime.model_dump() == config.runtime.model_dump()
    db.close.assert_awaited_once()
    broker.close.assert_awaited_once()


@pytest.mark.parametrize("pool", [WorkerPool.dependencies, WorkerPool.image])
@pytest.mark.parametrize("extra_installed", [False, True])
async def test_supply_chain_worker_fails_before_resources_without_extra_or_artifacts(
    supply_chain_settings, monkeypatch, pool, extra_installed
):
    if extra_installed:
        # The configured paths are deliberately absent.
        expected = "worker_runtime_unavailable"
    else:
        expected = "supply_chain_extra_required"
        original_import = builtins.__import__

        def without_extra(name, *args, **kwargs):
            if name.startswith("supply_chain_analyzer"):
                raise ModuleNotFoundError(name="supply_chain_analyzer")
            return original_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", without_extra)
    database, broker, consume = Mock(), Mock(), AsyncMock()
    monkeypatch.setattr(pipeline, "_database", database)
    monkeypatch.setattr(pipeline, "_broker", broker)
    monkeypatch.setattr(pipeline, "consume_worker", consume)
    rabbit = RabbitSettings(url="amqp://localhost/", _env_file=None)

    with pytest.raises(AnalyzerCatalogError, match=f"^{expected}$"):
        await pipeline.run_worker(supply_chain_settings, rabbit, asyncio.Event(), worker_pool=pool)

    database.assert_not_called()
    broker.assert_not_called()
    consume.assert_not_awaited()


async def test_image_worker_rejects_missing_policy_before_starting_tools(
    supply_chain_settings, tmp_path, monkeypatch
):
    from agenticsec.bootstrap import supply_chain_worker

    runtime = tmp_path / "runtime"
    (runtime / "registries.d").mkdir(parents=True)
    for path in ("releases.json", "trivy.yaml", "registries.conf", "registries.d/default.yaml"):
        (runtime / path).touch()
    monkeypatch.setattr(supply_chain_worker, "RUNTIME", runtime)
    probe, database = AsyncMock(), Mock()
    monkeypatch.setattr(supply_chain_worker.cli, "run_cli", probe)
    monkeypatch.setattr(pipeline, "_database", database)
    rabbit = RabbitSettings(url="amqp://localhost/", _env_file=None)

    with pytest.raises(AnalyzerCatalogError, match=r"^worker_runtime_unavailable$"):
        await pipeline.run_worker(
            supply_chain_settings, rabbit, asyncio.Event(), worker_pool=WorkerPool.image
        )

    probe.assert_not_awaited()
    database.assert_not_called()


async def test_worker_applies_startup_timeout_before_connecting_to_database(
    supply_chain_settings, monkeypatch
):
    from agenticsec.bootstrap import supply_chain_worker

    async def open_runtime(*_args):
        await asyncio.Future()

    prepare = AsyncMock(side_effect=open_runtime)
    monkeypatch.setattr(supply_chain_worker, "prepare_dependencies_worker", prepare)
    database = Mock()
    monkeypatch.setattr(pipeline, "_database", database)
    supply_chain_settings.project_pipeline = ProjectPipelineSettings(startup_timeout_seconds=0.01)
    rabbit = RabbitSettings(url="amqp://localhost/", _env_file=None)

    with pytest.raises(AnalyzerCatalogError, match=r"^supply_chain_startup_timeout$"):
        await pipeline.run_worker(
            supply_chain_settings, rabbit, asyncio.Event(), worker_pool=WorkerPool.dependencies
        )

    prepare.assert_awaited_once()
    database.assert_not_called()


async def test_invalid_registry_config_is_not_retained_in_startup_error(
    supply_chain_settings, monkeypatch
):
    from agenticsec.bootstrap import supply_chain_worker

    supply_chain_settings.supply_chain_image.registry_grants = (
        SupplyChainRegistryGrant(
            project_id="demo", registry="fixture:fixture@registry.example", repository_prefix="team"
        ),
    )
    prepare, database = AsyncMock(), Mock()
    monkeypatch.setattr(supply_chain_worker, "prepare_image_worker", prepare)
    monkeypatch.setattr(pipeline, "_database", database)
    rabbit = RabbitSettings(url="amqp://localhost/", _env_file=None)

    with pytest.raises(AnalyzerCatalogError, match=r"^supply_chain_runtime_unavailable$") as error:
        await pipeline.run_worker(
            supply_chain_settings, rabbit, asyncio.Event(), worker_pool=WorkerPool.image
        )

    assert error.value.__context__ is None
    prepare.assert_not_awaited()
    database.assert_not_called()
