import pytest
from asgi_lifespan import LifespanManager

from agenticsec.app import create_app, get_app
from agenticsec.config import Settings
from agenticsec.db import DatabasePool
from tests.fakes import HealthyDatabasePool

DATABASE_DSN = "postgresql://user:password@localhost:5432/database"


def test_get_app_reads_settings_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Check that the uvicorn entry point reads settings from environment variables."""
    monkeypatch.setenv("AGENTICSEC_DATABASE_DSN", DATABASE_DSN)

    application = get_app()

    assert application.state.settings.database_dsn.unicode_string() == DATABASE_DSN


async def test_lifespan_closes_database_pool_on_shutdown() -> None:
    """Check that the pool stays open while running and closes on shutdown."""
    pool = HealthyDatabasePool()

    async def create_pool(settings: Settings) -> DatabasePool:
        return pool

    application = create_app(Settings(database_dsn=DATABASE_DSN), create_pool)
    async with LifespanManager(application):
        assert not pool.closed

    assert pool.closed
