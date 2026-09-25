import pytest
from asgi_lifespan import LifespanManager

from agenticsec.app import create_app, get_app
from agenticsec.config import Settings
from agenticsec.db import DatabasePool
from tests.fakes import HealthyDatabasePool

DATABASE_DSN = "postgresql://user:password@localhost:5432/database"


def test_get_app_reads_settings_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверить, что точка входа uvicorn берёт настройки из переменных окружения."""
    monkeypatch.setenv("AGENTICSEC_DATABASE_DSN", DATABASE_DSN)

    application = get_app()

    assert application.state.settings.database_dsn.unicode_string() == DATABASE_DSN


async def test_lifespan_closes_database_pool_on_shutdown() -> None:
    """Проверить, что пул открыт во время работы и закрывается при остановке."""
    pool = HealthyDatabasePool()

    async def create_pool(settings: Settings) -> DatabasePool:
        return pool

    application = create_app(Settings(database_dsn=DATABASE_DSN), create_pool)
    async with LifespanManager(application):
        assert not pool.closed

    assert pool.closed
