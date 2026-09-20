from collections.abc import Awaitable, Callable
from typing import Protocol

import asyncpg

from agenticsec.config import Settings
from agenticsec.exceptions import DatabaseInitializationError, DatabaseShutdownError


class DatabasePool(Protocol):
    async def fetchval(self, query: str) -> object:
        """Выполнить запрос и вернуть первое значение"""

    async def close(self) -> None:
        """Закрыть пул"""


type DatabasePoolFactory = Callable[[Settings], Awaitable[DatabasePool]]


async def create_database_pool(settings: Settings) -> DatabasePool:
    try:
        pool = await asyncpg.create_pool(
            dsn=settings.database_dsn.unicode_string(),
            min_size=settings.database_pool_min_size,
            max_size=settings.database_pool_max_size,
            command_timeout=settings.database_command_timeout_seconds,
        )
    except (OSError, ValueError, asyncpg.PostgresError) as exc:
        raise DatabaseInitializationError("Не удалось создать пул PostgreSQL") from exc

    if pool is None:
        raise DatabaseInitializationError("Драйвер не создал пул PostgreSQL")
    return pool


async def close_database_pool(pool: DatabasePool) -> None:
    try:
        await pool.close()
    except (OSError, asyncpg.PostgresError) as exc:
        raise DatabaseShutdownError("Не удалось закрыть пул PostgreSQL") from exc
