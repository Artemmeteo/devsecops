import os
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import pytest
from asgi_lifespan import LifespanManager
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from agenticsec.app import create_app
from agenticsec.config import Settings
from tests.fakes import create_healthy_pool, create_test_settings, create_unavailable_pool


@pytest.fixture(autouse=True)
def isolated_settings_source(monkeypatch: pytest.MonkeyPatch) -> None:
    """Hide `AGENTICSEC_*` variables and the local `.env` from settings."""
    for name in tuple(os.environ):
        if name.upper().startswith("AGENTICSEC_"):
            monkeypatch.delenv(name)
    monkeypatch.setitem(Settings.model_config, "env_file", None)


@asynccontextmanager
async def serve_app(application: FastAPI) -> AsyncGenerator[AsyncClient]:
    """Run the app lifespan and return an in-memory HTTP client."""
    async with LifespanManager(application):
        transport = ASGITransport(app=application)
        async with AsyncClient(transport=transport, base_url="http://test") as http_client:
            yield http_client


@pytest.fixture
async def client() -> AsyncGenerator[AsyncClient]:
    """Return an app client with a healthy test database."""
    async with serve_app(create_app(create_test_settings(), create_healthy_pool)) as http_client:
        yield http_client


@pytest.fixture
async def unavailable_database_client() -> AsyncGenerator[AsyncClient]:
    """Return an app client with an unavailable test database."""
    application = create_app(create_test_settings(), create_unavailable_pool)
    async with serve_app(application) as http_client:
        yield http_client


@pytest.fixture
async def failing_route_client() -> AsyncGenerator[AsyncClient]:
    """Return an app client with a route that raises an unhandled error."""
    application = create_app(create_test_settings(), create_healthy_pool)

    @application.get("/boom")
    async def boom() -> None:
        raise RuntimeError("boom")

    async with serve_app(application) as http_client:
        yield http_client
