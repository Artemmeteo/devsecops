"""Launch the Project Scan sender, a pool worker, or both DLQ consumers."""

import argparse
import asyncio
import logging
import signal
import sys
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager, suppress
from datetime import timedelta
from functools import partial
from http.client import HTTPException

import aio_pika
import asyncpg
from aio_pika.abc import AbstractConnection
from aio_pika.exceptions import CONNECTION_EXCEPTIONS
from pydantic import TypeAdapter, ValidationError

from agenticsec.application.ports.project_scan import Analyzer
from agenticsec.config import ProjectWorkerPool, RabbitSettings, Settings
from agenticsec.infrastructure.rabbitmq.project_scan import (
    ROUTES,
    consume_dead_letters,
    consume_worker,
    open_publisher,
    prepare_topology,
)
from agenticsec.logging_config import setup_logging
from agenticsec.project_inputs.local_reader import LocalSnapshotReader
from agenticsec.project_runs.foundation_profile import FOUNDATION_CODE, FOUNDATION_CONFIG
from agenticsec.project_runs.jobs import WorkerPool
from agenticsec.project_runs.models import AnalyzerKey
from agenticsec.project_runs.postgres_execution import PostgresExecutionStore
from agenticsec.project_runs.postgres_outbox import PostgresOutboxStore
from agenticsec.services.project_outbox_sender import ProjectOutboxSender
from agenticsec.services.project_worker import ProjectWorker
from agenticsec.tools.foundation_scan import FoundationCodeAnalyzer, FoundationConfigAnalyzer

_LOG = logging.getLogger(__name__)
_CLOSE_TIMEOUT = 5
_POOL = TypeAdapter(ProjectWorkerPool)


@asynccontextmanager
async def _broker(settings: Settings, rabbit: RabbitSettings) -> AsyncIterator[AbstractConnection]:
    connection = await aio_pika.connect_robust(
        rabbit.url.unicode_string(), timeout=settings.project_pipeline.startup_timeout_seconds
    )
    try:
        yield connection
    finally:
        async with asyncio.timeout(_CLOSE_TIMEOUT):
            await connection.close()


@asynccontextmanager
async def _database(settings: Settings) -> AsyncIterator[asyncpg.Pool]:
    async with asyncio.timeout(settings.project_pipeline.startup_timeout_seconds):
        pool = await asyncpg.create_pool(
            settings.database_dsn.unicode_string(),
            min_size=settings.database_pool_min_size,
            max_size=settings.database_pool_max_size,
            command_timeout=settings.database_command_timeout_seconds,
        )
    try:
        yield pool
    finally:
        async with asyncio.timeout(_CLOSE_TIMEOUT):
            await pool.close()  # asyncpg terminates the pool if close is cancelled.


def _execution_store(
    pool: asyncpg.Pool, settings: Settings, rabbit: RabbitSettings
) -> PostgresExecutionStore:
    config = settings.project_pipeline
    return PostgresExecutionStore(
        pool,
        max_attempts=rabbit.max_attempts,
        lease_duration=timedelta(seconds=config.execution_lease_seconds),
        dispatch_timeout=config.dispatch_timeout,
    )


async def run_sender(settings: Settings, rabbit: RabbitSettings, stop: asyncio.Event) -> None:
    config = settings.project_pipeline
    async with _database(settings) as pool, _broker(settings, rabbit) as connection:
        store = PostgresOutboxStore(
            pool,
            lease_duration=timedelta(seconds=config.outbox_lease_seconds),
            max_attempts=rabbit.max_attempts,
        )
        async with open_publisher(connection, rabbit) as publisher:
            await ProjectOutboxSender(
                store,
                publisher,
                tuple(ROUTES),
                retry_interval=timedelta(seconds=config.retry_delay_seconds),
                max_retry_interval=timedelta(seconds=max(30, config.retry_delay_seconds)),
                confirm_timeout=timedelta(seconds=rabbit.confirm_timeout),
                stop=stop,
            ).run()


async def run_worker(
    settings: Settings,
    rabbit: RabbitSettings,
    stop: asyncio.Event,
    *,
    worker_pool: ProjectWorkerPool,
) -> None:
    if settings.snapshot_root is None:
        raise ValueError("snapshot_root_required")
    config = settings.project_pipeline
    reader = LocalSnapshotReader(settings.snapshot_root, settings.snapshot_project_ids)
    analyzers: dict[WorkerPool, dict[AnalyzerKey, Analyzer]] = {
        WorkerPool.code: {FOUNDATION_CODE.analyzer_key: FoundationCodeAnalyzer()},
        WorkerPool.config: {FOUNDATION_CONFIG.analyzer_key: FoundationConfigAnalyzer()},
    }
    async with _database(settings) as pool, _broker(settings, rabbit) as connection:
        worker = ProjectWorker(
            _execution_store(pool, settings, rabbit),
            reader,
            analyzers[worker_pool],
            worker_pool,
            renew_interval=timedelta(seconds=config.renew_interval_seconds),
            retry_delay=timedelta(seconds=config.retry_delay_seconds),
        )
        await consume_worker(connection, rabbit, worker_pool, worker, stop=stop)


async def run_dlq(settings: Settings, rabbit: RabbitSettings, stop: asyncio.Event) -> None:
    async with _database(settings) as pool, _broker(settings, rabbit) as connection:
        await consume_dead_letters(
            connection, rabbit, _execution_store(pool, settings, rabbit), stop=stop
        )


async def run_topology(settings: Settings, rabbit: RabbitSettings, stop: asyncio.Event) -> None:
    startup_timeout = settings.project_pipeline.startup_timeout_seconds
    async with asyncio.timeout(startup_timeout), _broker(settings, rabbit) as connection:
        await prepare_topology(connection, rabbit, startup_timeout)


async def _serve(runner: Callable[[asyncio.Event], Awaitable[None]], grace: float) -> None:
    loop = asyncio.get_running_loop()
    signals = (signal.SIGTERM, signal.SIGINT)
    stop = asyncio.Event()
    for sig in signals:
        loop.add_signal_handler(sig, stop.set)

    async def run() -> None:
        await runner(stop)

    task = asyncio.create_task(run())
    stopping = asyncio.create_task(stop.wait())
    try:
        done, _ = await asyncio.wait((task, stopping), return_when=asyncio.FIRST_COMPLETED)
        if task not in done:
            done, _ = await asyncio.wait((task,), timeout=grace)
            if not done:
                _LOG.warning("project_pipeline_shutdown_deadline")
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task
                return
        await task
    finally:
        for sig in signals:
            loop.remove_signal_handler(sig)
        stopping.cancel()
        if not task.done():
            task.cancel()
        await asyncio.gather(task, stopping, return_exceptions=True)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="role", required=True)
    commands.add_parser("topology")
    commands.add_parser("sender")
    commands.add_parser("dlq")
    worker = commands.add_parser("worker")
    worker.add_argument("--pool", choices=tuple(ROUTES), required=True)
    args = parser.parse_args(argv)

    try:
        settings, rabbit = Settings(), RabbitSettings()
        config = settings.project_pipeline
        if (
            config.outbox_lease_seconds
            <= rabbit.confirm_timeout + settings.database_command_timeout_seconds
        ):
            print(
                "Project Scan outbox lease must cover broker confirmation and database settlement.",
                file=sys.stderr,
            )
            return 1
        setup_logging(settings.log_level)
        match args.role:
            case "topology":
                runner = partial(run_topology, settings, rabbit)
            case "sender":
                runner = partial(run_sender, settings, rabbit)
            case "worker":
                runner = partial(
                    run_worker, settings, rabbit, worker_pool=_POOL.validate_python(args.pool)
                )
            case "dlq":
                runner = partial(run_dlq, settings, rabbit)
        asyncio.run(_serve(runner, config.shutdown_grace_seconds))
    except ValidationError, ValueError:
        print("Invalid Project Scan settings.", file=sys.stderr)
    except (
        ExceptionGroup,
        HTTPException,
        asyncpg.PostgresError,
        asyncpg.InterfaceError,
        *CONNECTION_EXCEPTIONS,
    ):
        _LOG.error("project_pipeline_unavailable")
    else:
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
