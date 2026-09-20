import logging
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager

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


def create_lifespan(
    settings: Settings,
    pool_factory: DatabasePoolFactory,
) -> Callable[[FastAPI], AbstractAsyncContextManager[None]]:

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        setup_logging(settings.log_level)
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

    return lifespan


def create_app(settings: Settings, pool_factory: DatabasePoolFactory) -> FastAPI:
    application = FastAPI(
        title=settings.app_name,
        version=__version__,
        lifespan=create_lifespan(settings, pool_factory),
    )
    application.state.settings = settings
    application.add_middleware(RequestContextMiddleware)
    application.include_router(health_router)
    application.include_router(version_router)
    return application


app = create_app(Settings(), create_database_pool)
