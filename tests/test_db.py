"""Проверить управление пулом PostgreSQL."""

import asyncpg
import pytest

from agenticsec import db
from agenticsec.config import Settings
from agenticsec.exceptions import DatabaseInitializationError, DatabaseShutdownError
from tests.fakes import FailingCloseDatabasePool, HealthyDatabasePool

DATABASE_DSN = "postgresql://user:password@localhost:5432/database"


async def test_create_database_pool_passes_validated_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Проверить параметры создания ленивого пула."""
    expected_pool = HealthyDatabasePool()

    async def fake_create_pool(
        *,
        dsn: str,
        min_size: int,
        max_size: int,
        command_timeout: float,
    ) -> asyncpg.Pool:
        assert dsn == DATABASE_DSN
        assert min_size == 0
        assert max_size == 7
        assert command_timeout == 4
        return expected_pool

    monkeypatch.setattr(db.asyncpg, "create_pool", fake_create_pool)
    settings = Settings(
        database_dsn=DATABASE_DSN,
        database_pool_max_size=7,
        database_command_timeout_seconds=4,
    )

    pool = await db.create_database_pool(settings)

    assert pool is expected_pool


async def test_create_database_pool_wraps_driver_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Проверить стабильное исключение при ошибке драйвера."""

    async def failing_create_pool(
        *,
        dsn: str,
        min_size: int,
        max_size: int,
        command_timeout: float,
    ) -> asyncpg.Pool:
        raise OSError("driver details")

    monkeypatch.setattr(db.asyncpg, "create_pool", failing_create_pool)

    with pytest.raises(DatabaseInitializationError, match="Не удалось создать пул PostgreSQL"):
        await db.create_database_pool(Settings(database_dsn=DATABASE_DSN))


async def test_create_database_pool_rejects_empty_driver_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Проверить защиту от пустого результата драйвера."""

    async def empty_create_pool(
        *,
        dsn: str,
        min_size: int,
        max_size: int,
        command_timeout: float,
    ) -> asyncpg.Pool | None:
        return None

    monkeypatch.setattr(db.asyncpg, "create_pool", empty_create_pool)

    with pytest.raises(DatabaseInitializationError, match="Драйвер не создал пул PostgreSQL"):
        await db.create_database_pool(Settings(database_dsn=DATABASE_DSN))


async def test_close_database_pool_wraps_driver_error() -> None:
    """Проверить стабильное исключение при ошибке закрытия."""
    with pytest.raises(DatabaseShutdownError, match="Не удалось закрыть пул PostgreSQL"):
        await db.close_database_pool(FailingCloseDatabasePool())
