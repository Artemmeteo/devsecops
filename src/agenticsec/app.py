import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from agenticsec import __version__
from agenticsec.api.health import router as health_router
from agenticsec.api.version import router as version_router
from agenticsec.config import Settings
from agenticsec.db import (
    DatabasePoolFactory,
    close_database_pool,
    create_database_pool,
)
from agenticsec.logging_config import setup_logging
from agenticsec.middleware import RequestContextMiddleware

log = logging.getLogger(__name__)


def create_app(settings: Settings, pool_factory: DatabasePoolFactory) -> FastAPI:
    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        pool = await pool_factory(settings)
        application.state.database_pool = pool
        log.info(
            "Приложение %s v%s запущено в окружении %s",
            settings.app_name,
            __version__,
            settings.environment.value,
        )
        try:
            yield
        finally:
            await close_database_pool(pool)
            log.info("Приложение остановлено")

    application = FastAPI(
        title=settings.app_name,
        description="API мультиагентной DevSecOps-системы AgenticSec.",
        version=__version__,
        openapi_tags=[
            {"name": "health", "description": "Liveness и readiness для оркестратора"},
            {"name": "metadata", "description": "Сведения о приложении"},
        ],
        lifespan=lifespan,
    )
    application.state.settings = settings
    application.add_middleware(RequestContextMiddleware)
    application.include_router(health_router)
    application.include_router(version_router)
    return application


def get_app() -> FastAPI:
    """Собрать приложение из переменных окружения для `uvicorn --factory`."""
    settings = Settings()
    setup_logging(settings.log_level)
    return create_app(settings, create_database_pool)
