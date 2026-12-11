"""Launch the Project Review topology, sender, worker or dead-letter consumer."""

import argparse
import asyncio
import logging
import os
import sys
from collections.abc import AsyncGenerator, Sequence
from contextlib import asynccontextmanager
from datetime import timedelta
from functools import partial
from http.client import HTTPException

import asyncpg
from aio_pika.exceptions import CONNECTION_EXCEPTIONS

from agenticsec.application.ports.project_review import ReviewRunner
from agenticsec.application.ports.project_review_telemetry import (
    NO_TELEMETRY,
    ProjectReviewTelemetry,
)
from agenticsec.bootstrap.project_pipeline import _broker, _database, _serve
from agenticsec.config import ProjectReviewSettings, RabbitSettings, Settings
from agenticsec.infrastructure.project_review.postgres_dispatch import (
    PostgresReviewExecutionStore,
    PostgresReviewOutboxStore,
)
from agenticsec.infrastructure.project_review.project_scan import ProjectScanReportReader
from agenticsec.infrastructure.project_review.telemetry import (
    NoOpProcessTelemetry,
    ProcessReviewTelemetry,
)
from agenticsec.infrastructure.rabbitmq.project_review import (
    consume_dead_letters,
    consume_worker,
    open_review_publisher,
    prepare_topology,
)
from agenticsec.logging_config import setup_logging
from agenticsec.project_inputs.local_reader import LocalSnapshotReader
from agenticsec.project_runs.postgres_queries import PostgresRunQueries
from agenticsec.services.project_review_sender import ReviewOutboxSender
from agenticsec.services.project_review_worker import ProjectReviewWorker

_LOG = logging.getLogger(__name__)


@asynccontextmanager
async def _telemetry(
    models: frozenset[str] = frozenset(),
) -> AsyncGenerator[ProcessReviewTelemetry]:
    observer = None
    enabled = os.environ.get("AGENTICSEC_REVIEW_TELEMETRY_ENABLED", "false").strip().lower()
    if enabled == "true":
        try:
            from agenticsec.infrastructure.project_review.telemetry.exporter import (
                LangfuseHTTPExporter,
            )
            from agenticsec.infrastructure.project_review.telemetry.otel import (
                OpenTelemetryReviewTelemetry,
            )

            sink = LangfuseHTTPExporter(
                os.environ.get("AGENTICSEC_REVIEW_OTLP_ENDPOINT", ""),
                os.environ.get("LANGFUSE_PROJECT_ID", ""),
                os.environ.get("LANGFUSE_SECRET_KEY", ""),
            )
            observer = OpenTelemetryReviewTelemetry(sink, models=models)
        except Exception:  # noqa: BLE001 - optional SDK/config errors must not affect Review.
            _LOG.warning("review_telemetry_init_failed")
    elif enabled != "false":
        _LOG.warning("review_telemetry_invalid_config")
    try:
        yield observer if observer is not None else NoOpProcessTelemetry()
    finally:
        if observer is not None:
            try:
                await observer.close()
            except Exception:  # noqa: BLE001 - a teardown error must not mask process cancellation.
                _LOG.warning("review_telemetry_shutdown_failed")


def _config(settings: Settings) -> ProjectReviewSettings:
    if settings.project_review is None:
        raise ValueError("project_review_required")
    return settings.project_review


def _store(pool: asyncpg.Pool, config: ProjectReviewSettings) -> PostgresReviewExecutionStore:
    return PostgresReviewExecutionStore(
        pool,
        lease_duration=timedelta(seconds=config.execution_lease_seconds),
        dispatch_timeout=timedelta(seconds=config.dispatch_timeout_seconds),
        max_attempts=config.max_attempts,
    )


async def run_worker(
    settings: Settings,
    rabbit: RabbitSettings,
    stop: asyncio.Event,
    *,
    workflow: ReviewRunner,
    telemetry: ProjectReviewTelemetry = NO_TELEMETRY,
    allowed_metadata_projects: frozenset[str] | None = None,
    allowed_excerpt_projects: frozenset[str] = frozenset(),
) -> None:
    config = _config(settings)
    async with _database(settings) as pool, _broker(settings, rabbit) as connection:
        worker = ProjectReviewWorker(
            _store(pool, config),
            ProjectScanReportReader(PostgresRunQueries(pool)),
            workflow,
            telemetry=telemetry,
            renew_interval=timedelta(seconds=config.renew_interval_seconds),
            execution_timeout=timedelta(seconds=config.execution_timeout_seconds),
            retry_delay=timedelta(seconds=settings.project_pipeline.retry_delay_seconds),
            allowed_metadata_projects=allowed_metadata_projects,
            allowed_excerpt_projects=allowed_excerpt_projects,
        )
        await consume_worker(connection, rabbit, worker, stop=stop, telemetry=telemetry)


async def run_llm_worker(settings: Settings, rabbit: RabbitSettings, stop: asyncio.Event) -> None:
    from project_review.application.workflow import ReviewWorkflow
    from project_review.infrastructure.pydantic_ai.evidence import PydanticAIEvidenceVerifier
    from project_review.infrastructure.pydantic_ai.prompts import role_instructions
    from project_review.infrastructure.pydantic_ai.providers import open_review_models
    from project_review.infrastructure.pydantic_ai.recommendations import (
        PydanticAIRecommendationWriter,
    )
    from project_review.infrastructure.pydantic_ai.settings import ReviewWorkerSettings

    from agenticsec.infrastructure.project_review.snapshot_evidence import SnapshotEvidenceReader

    review_config = _config(settings)
    config = ReviewWorkerSettings.model_validate_json(
        os.environ.get("AGENTICSEC_PROJECT_REVIEW_WORKER", "{}")
    )
    evidence = config.models.evidence
    role_instructions("evidence_verifier", evidence.prompt_version)
    role_instructions("recommendation_writer", config.models.recommendations.prompt_version)
    models_for_export = frozenset((evidence.model_id, config.models.recommendations.model_id))
    async with (
        _telemetry(models_for_export) as telemetry,
        open_review_models(config.models) as models,
    ):
        excerpt_projects: frozenset[str] = frozenset()
        evidence_reader = None
        if settings.snapshot_root is not None and models.excerpt_evidence is not None:
            excerpt_projects = frozenset(
                grant.project_id
                for grant in review_config.excerpt_grants
                if grant.project_id in config.allowed_projects
                and grant.permits(evidence.provider, evidence.model_id, evidence.allowed_endpoints)
            )
            if excerpt_projects:
                evidence_reader = SnapshotEvidenceReader(
                    LocalSnapshotReader(settings.snapshot_root, excerpt_projects)
                )
        workflow = ReviewWorkflow(
            PydanticAIEvidenceVerifier(
                models.evidence,
                evidence,
                telemetry=telemetry,
                excerpt_model=models.excerpt_evidence if excerpt_projects else None,
            ),
            PydanticAIRecommendationWriter(
                models.recommendations, config.models.recommendations, telemetry=telemetry
            ),
            config.max_groups,
            evidence_reader=evidence_reader,
            telemetry=telemetry,
        )
        await run_worker(
            settings,
            rabbit,
            stop,
            workflow=workflow,
            telemetry=telemetry,
            allowed_metadata_projects=config.allowed_projects,
            allowed_excerpt_projects=excerpt_projects,
        )


async def run_sender(settings: Settings, rabbit: RabbitSettings, stop: asyncio.Event) -> None:
    config = _config(settings)
    if (
        config.outbox_lease_seconds
        <= rabbit.confirm_timeout + settings.database_command_timeout_seconds
    ):
        raise ValueError("review_outbox_lease_too_short")
    retry = settings.project_pipeline.retry_delay_seconds
    async with _database(settings) as pool, _broker(settings, rabbit) as connection:
        store = PostgresReviewOutboxStore(
            pool, lease_duration=timedelta(seconds=config.outbox_lease_seconds)
        )
        async with (
            _telemetry() as telemetry,
            open_review_publisher(connection, rabbit) as publisher,
        ):
            await ReviewOutboxSender(
                store,
                publisher,
                retry_interval=timedelta(seconds=retry),
                max_retry_interval=timedelta(seconds=max(30, retry)),
                confirm_timeout=timedelta(seconds=rabbit.confirm_timeout),
                stop=stop,
                telemetry=telemetry,
            ).run()


async def run_dlq(settings: Settings, rabbit: RabbitSettings, stop: asyncio.Event) -> None:
    config = _config(settings)
    async with _database(settings) as pool, _broker(settings, rabbit) as connection:
        async with _telemetry() as telemetry:
            await consume_dead_letters(
                connection, rabbit, _store(pool, config), stop=stop, telemetry=telemetry
            )


async def run_topology(settings: Settings, rabbit: RabbitSettings, stop: asyncio.Event) -> None:
    _config(settings)
    timeout = settings.project_pipeline.startup_timeout_seconds
    async with asyncio.timeout(timeout), _broker(settings, rabbit) as connection:
        await prepare_topology(connection, rabbit, timeout)


def main(argv: Sequence[str] | None = None) -> int:
    commands = {
        "topology": run_topology,
        "sender": run_sender,
        "dlq": run_dlq,
        "worker": run_llm_worker,
    }
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=commands)
    role = parser.parse_args(argv).role
    try:
        settings, rabbit = Settings(), RabbitSettings()
        setup_logging(settings.log_level)
        runner = partial(commands[role], settings, rabbit)
        asyncio.run(_serve(runner, settings.project_pipeline.shutdown_grace_seconds))
    except ValueError, ModuleNotFoundError:
        print("Invalid Project Review settings.", file=sys.stderr)
    except (
        ExceptionGroup,
        HTTPException,
        asyncpg.PostgresError,
        asyncpg.InterfaceError,
        *CONNECTION_EXCEPTIONS,
    ):
        _LOG.error("project_review_unavailable")
    else:
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
