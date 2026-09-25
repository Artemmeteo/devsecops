import os
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from asgi_lifespan import LifespanManager
from httpx import ASGITransport, AsyncClient

from agenticsec.app import create_app
from agenticsec.config import Environment, Settings
from tests.fakes import create_healthy_pool, create_unavailable_pool


@pytest.fixture(autouse=True)
def isolated_settings_source(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Hide `AGENTICSEC_*` variables and the local `.env` from settings."""
    for name in tuple(os.environ):
        if name.upper().startswith("AGENTICSEC_"):
            monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)


def create_test_settings() -> Settings:
    """Create settings that do not depend on the local `.env`."""
    return Settings(
        app_name="AgenticSec Test",
        environment=Environment.test,
        database_dsn="postgresql://test:test@127.0.0.1:59999/test",
    )


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    """Return an app client with a healthy test database."""
    application = create_app(create_test_settings(), create_healthy_pool)
    async with LifespanManager(application):
        transport = ASGITransport(app=application)
        async with AsyncClient(transport=transport, base_url="http://test") as http_client:
            yield http_client


@pytest.fixture
async def unavailable_database_client() -> AsyncIterator[AsyncClient]:
    """Return an app client with an unavailable test database."""
    application = create_app(create_test_settings(), create_unavailable_pool)
    async with LifespanManager(application):
        transport = ASGITransport(app=application)
        async with AsyncClient(transport=transport, base_url="http://test") as http_client:
            yield http_client


@pytest.fixture
async def failing_route_client() -> AsyncIterator[AsyncClient]:
    """Return an app client with a route that raises an unhandled error."""
    application = create_app(create_test_settings(), create_healthy_pool)

    @application.get("/boom")
    async def boom() -> None:
        raise RuntimeError("boom")

    async with LifespanManager(application):
        transport = ASGITransport(app=application)
        async with AsyncClient(transport=transport, base_url="http://test") as http_client:
            yield http_client
