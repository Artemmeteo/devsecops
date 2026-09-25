import asyncio

import asyncpg

from agenticsec.config import Environment, Settings
from agenticsec.db import DatabasePool

DATABASE_DSN = "postgresql://user:password@127.0.0.1:59999/database"


def create_test_settings() -> Settings:
    """Create test settings with an unreachable database."""
    return Settings(
        app_name="AgenticSec Test",
        environment=Environment.test,
        database_dsn=DATABASE_DSN,
    )


class HealthyDatabasePool:
    """Return a successful PostgreSQL response without network access."""

    def __init__(self, version: str = "17.6") -> None:
        """Store the test PostgreSQL version."""
        self.version = version
        self.closed = False

    async def fetchval(self, query: str) -> object:
        """Return the configured PostgreSQL version."""
        if query != "SHOW server_version":
            raise AssertionError(f"Unexpected query: {query}")
        return self.version

    async def close(self) -> None:
        """Record that the pool was closed."""
        self.closed = True


class UnavailableDatabasePool:
    """Simulate an unavailable PostgreSQL."""

    async def fetchval(self, query: str) -> object:
        """Raise a network error on check."""
        raise OSError("connection refused")

    async def close(self) -> None:
        """Close the test pool."""


class ClosedDatabasePool:
    """Simulate a call to an already closed pool."""

    async def fetchval(self, query: str) -> object:
        """Raise a driver client error."""
        raise asyncpg.InterfaceError("pool is closed")

    async def close(self) -> None:
        """Close the test pool."""


class ProtocolErrorDatabasePool:
    """Simulate a broken exchange with PostgreSQL."""

    async def fetchval(self, query: str) -> object:
        """Raise an internal driver error."""
        raise asyncpg.exceptions.ProtocolError("unexpected message")

    async def close(self) -> None:
        """Close the test pool."""


class SlowDatabasePool:
    """Simulate a PostgreSQL that does not answer in time."""

    async def fetchval(self, query: str) -> object:
        """Wait longer than the check timeout."""
        await asyncio.sleep(10)
        return "17.6"

    async def close(self) -> None:
        """Close the test pool."""


class InvalidVersionDatabasePool:
    """Simulate an invalid PostgreSQL response."""

    async def fetchval(self, query: str) -> object:
        """Return a value of an unexpected type."""
        return 17

    async def close(self) -> None:
        """Close the test pool."""


class FailingCloseDatabasePool(HealthyDatabasePool):
    """Simulate a pool shutdown error."""

    async def close(self) -> None:
        """Raise a shutdown error."""
        raise OSError("close failed")


async def create_healthy_pool(settings: Settings) -> DatabasePool:
    """Create an available test pool."""
    return HealthyDatabasePool()


async def create_unavailable_pool(settings: Settings) -> DatabasePool:
    """Create an unavailable test pool."""
    return UnavailableDatabasePool()
