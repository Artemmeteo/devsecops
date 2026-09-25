import asyncio
import logging
import time

import asyncpg

from agenticsec.db import DatabasePool
from agenticsec.schemas import ComponentHealth, ComponentStatus, HealthResponse, HealthStatus

log = logging.getLogger(__name__)

POSTGRES_VERSION_QUERY = "SHOW server_version"


def _elapsed_ms(started_at: float) -> float:
    return round((time.perf_counter() - started_at) * 1000, 3)


async def _fetch_postgres_version(pool: DatabasePool, timeout_seconds: float) -> object:
    async with asyncio.timeout(timeout_seconds):
        return await pool.fetchval(POSTGRES_VERSION_QUERY)


async def check_postgres(pool: DatabasePool, timeout_seconds: float) -> ComponentHealth:
    """Проверить доступность, версию и время ответа PostgreSQL."""
    started_at = time.perf_counter()
    try:
        version = await _fetch_postgres_version(pool, timeout_seconds)
    except (OSError, TimeoutError, asyncpg.PostgresError, asyncpg.InterfaceError):
        log.warning("Проверка PostgreSQL завершилась ошибкой", exc_info=True)
        return ComponentHealth(
            status=ComponentStatus.unavailable,
            version=None,
            response_time_ms=_elapsed_ms(started_at),
            message="PostgreSQL недоступен",
        )

    if not isinstance(version, str):
        log.error("PostgreSQL вернул некорректный тип версии: %s", type(version).__name__)
        return ComponentHealth(
            status=ComponentStatus.unavailable,
            version=None,
            response_time_ms=_elapsed_ms(started_at),
            message="PostgreSQL вернул некорректный ответ",
        )

    return ComponentHealth(
        status=ComponentStatus.available,
        version=version,
        response_time_ms=_elapsed_ms(started_at),
        message="PostgreSQL доступен",
    )


async def build_health_report(pool: DatabasePool, timeout_seconds: float) -> HealthResponse:
    postgres = await check_postgres(pool, timeout_seconds)
    health_status = (
        HealthStatus.healthy
        if postgres.status is ComponentStatus.available
        else HealthStatus.degraded
    )
    return HealthResponse(status=health_status, components={"postgresql": postgres})
