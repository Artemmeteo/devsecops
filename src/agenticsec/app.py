import asyncio
import logging
from collections.abc import AsyncGenerator
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryFile

import asyncpg
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from agenticsec import __version__
from agenticsec.api.health import router as health_router
from agenticsec.api.project_access import access_error_response
from agenticsec.api.runs import router as runs_router
from agenticsec.api.snapshots import SnapshotUploads
from agenticsec.api.snapshots import router as snapshots_router
from agenticsec.api.version import router as version_router
from agenticsec.bootstrap.analyzer_catalog import build_analyzer_catalog
from agenticsec.config import Environment, Settings
from agenticsec.db import (
    DatabasePoolFactory,
    close_database_pool,
    create_database_pool,
)
from agenticsec.infrastructure.rabbitmq.project_scan import ROUTES
from agenticsec.logging_config import setup_logging
from agenticsec.middleware import RequestContextMiddleware
from agenticsec.project_inputs.ingest import SnapshotIngestService
from agenticsec.project_inputs.local_reader import LocalSnapshotReader
from agenticsec.project_runs.postgres_queries import PostgresRunQueries
from agenticsec.project_runs.postgres_submission import PostgresRunSubmissionStore
from agenticsec.services.project_access import ProjectAccessError, ProjectUploadAuthorizer
from agenticsec.services.project_runs import ProjectRuns

log = logging.getLogger(__name__)


def _prepare_snapshot_storage(root: Path) -> Path:
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    staging = root / ".tmp"
    staging.mkdir(mode=0o700, exist_ok=True)
    # Probe both the ingest directory and the default spool location used by Starlette.
    for directory in (root, staging, None):
        with TemporaryFile(dir=directory) as probe:
            probe.write(b"1")
            probe.flush()
    return staging


def create_app(settings: Settings, pool_factory: DatabasePoolFactory) -> FastAPI:
    review_settings = settings.project_review

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncGenerator[None]:
        profiles = settings.project_run_profiles
        pool_limits = settings.project_pipeline.pool_limits
        build_analyzer_catalog(settings).validate_profiles(profiles, ROUTES.keys(), pool_limits)
        pool = await pool_factory(settings)
        application.state.database_pool = pool
        log.info(
            "Application %s v%s started in %s environment",
            settings.app_name,
            __version__,
            settings.environment.value,
        )
        try:
            application.state.project_runs = None
            application.state.run_queries = None
            application.state.project_reviews = None
            if isinstance(pool, asyncpg.Pool):
                submissions = PostgresRunSubmissionStore(
                    pool,
                    pool_limits,
                    settings.project_pipeline.dispatch_timeout,
                )
                reader = (
                    LocalSnapshotReader(
                        settings.snapshot_root,
                        settings.snapshot_project_ids,
                    )
                    if settings.snapshot_root is not None
                    else None
                )
                application.state.project_runs = ProjectRuns(submissions, profiles, reader)
                run_queries = PostgresRunQueries(pool)
                application.state.run_queries = run_queries
                if review_settings is not None:
                    from agenticsec.infrastructure.project_review.postgres import (
                        PostgresReviewStore,
                    )
                    from agenticsec.infrastructure.project_review.project_scan import (
                        ProjectScanReportReader,
                    )
                    from agenticsec.services.project_reviews import ProjectReviews

                    application.state.project_reviews = ProjectReviews(
                        ProjectScanReportReader(run_queries),
                        PostgresReviewStore(
                            pool,
                            review_settings.max_pending_reviews,
                            timedelta(seconds=review_settings.dispatch_timeout_seconds),
                        ),
                        review_settings.workflow_version,
                        excerpt_projects=review_settings.excerpt_project_ids,
                    )
            limits = settings.snapshot_upload_limits
            with ThreadPoolExecutor(max_workers=limits.max_concurrent_uploads) as executor:
                application.state.snapshot_uploads = None
                if settings.snapshot_root is not None:
                    try:
                        staging = await asyncio.to_thread(
                            _prepare_snapshot_storage, settings.snapshot_root
                        )
                    except OSError:
                        log.warning("snapshot_ingest_unavailable")
                    else:
                        application.state.snapshot_uploads = SnapshotUploads(
                            SnapshotIngestService(
                                settings.snapshot_root, limits, staging_dir=staging
                            ),
                            limits,
                            asyncio.Semaphore(limits.max_concurrent_uploads),
                            executor,
                        )
                yield
        finally:
            await close_database_pool(pool)
            log.info("Application stopped")

    application = FastAPI(
        title=settings.app_name,
        description="API of the AgenticSec multi-agent DevSecOps system.",
        version=__version__,
        openapi_tags=[
            {"name": "health", "description": "Liveness and readiness for the orchestrator"},
            {"name": "metadata", "description": "Application information"},
        ],
        lifespan=lifespan,
    )
    application.state.settings = settings
    application.state.project_authorizer = ProjectUploadAuthorizer(settings.snapshot_upload_grants)
    application.add_exception_handler(ProjectAccessError, access_error_response)
    application.add_middleware(RequestContextMiddleware)
    application.include_router(health_router)
    application.include_router(version_router)
    application.include_router(snapshots_router)
    application.include_router(runs_router)
    if review_settings is not None:
        from agenticsec.api.project_reviews import router as reviews_router

        application.include_router(reviews_router)
    if settings.project_demo_enabled and settings.environment in (
        Environment.development,
        Environment.test,
    ):
        from agenticsec.api.project_demo import DEMO_DIRECTORY
        from agenticsec.api.project_demo import router as demo_router

        application.include_router(demo_router)
        application.mount(
            "/demo/assets", StaticFiles(directory=DEMO_DIRECTORY / "assets"), name="demo-assets"
        )
    return application


def get_app() -> FastAPI:
    """Build the app from environment variables for `uvicorn --factory`."""
    settings = Settings()
    setup_logging(settings.log_level)
    return create_app(settings, create_database_pool)
