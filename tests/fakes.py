"""Определить изолированные реализации инфраструктурных контрактов."""

import asyncpg

from agenticsec.config import Settings
from agenticsec.db import DatabasePool


class HealthyDatabasePool:
    """Вернуть успешный ответ PostgreSQL без сетевого доступа."""

    def __init__(self, version: str = "17.6") -> None:
        """Сохранить тестовую версию PostgreSQL."""
        self.version = version
        self.closed = False

    async def fetchval(self, query: str) -> object:
        """Вернуть настроенную версию PostgreSQL."""
        if query != "SHOW server_version":
            raise AssertionError(f"Неожиданный запрос: {query}")
        return self.version

    async def close(self) -> None:
        """Зафиксировать закрытие пула."""
        self.closed = True


class UnavailableDatabasePool:
    """Имитировать недоступный PostgreSQL."""

    async def fetchval(self, query: str) -> object:
        """Выбросить сетевую ошибку при проверке."""
        raise OSError("connection refused")

    async def close(self) -> None:
        """Закрыть тестовый пул."""


class ClosedDatabasePool:
    """Имитировать обращение к уже закрытому пулу."""

    async def fetchval(self, query: str) -> object:
        """Выбросить клиентскую ошибку драйвера."""
        raise asyncpg.InterfaceError("pool is closed")

    async def close(self) -> None:
        """Закрыть тестовый пул."""


class InvalidVersionDatabasePool:
    """Имитировать некорректный ответ PostgreSQL."""

    async def fetchval(self, query: str) -> object:
        """Вернуть значение неожиданного типа."""
        return 17

    async def close(self) -> None:
        """Закрыть тестовый пул."""


class FailingCloseDatabasePool(HealthyDatabasePool):
    """Имитировать ошибку закрытия пула."""

    async def close(self) -> None:
        """Выбросить ошибку закрытия."""
        raise OSError("close failed")


async def create_healthy_pool(settings: Settings) -> DatabasePool:
    """Создать доступный тестовый пул."""
    return HealthyDatabasePool()


async def create_unavailable_pool(settings: Settings) -> DatabasePool:
    """Создать недоступный тестовый пул."""
    return UnavailableDatabasePool()
