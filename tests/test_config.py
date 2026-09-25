"""Проверить контракт настроек приложения."""

import pytest
from pydantic import ValidationError

from agenticsec.config import Environment, Settings

DATABASE_DSN = "postgresql://user:password@localhost:5432/database"


def test_settings_read_prefixed_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверить чтение переменных только с префиксом приложения."""
    monkeypatch.setenv("AGENTICSEC_ENVIRONMENT", "production")
    monkeypatch.setenv("AGENTICSEC_DATABASE_POOL_MAX_SIZE", "20")
    monkeypatch.setenv("AGENTICSEC_DATABASE_DSN", DATABASE_DSN)

    settings = Settings(_env_file=None)

    assert settings.environment is Environment.production
    assert settings.database_pool_max_size == 20
    assert settings.database_dsn.unicode_string() == DATABASE_DSN


def test_settings_require_database_dsn() -> None:
    """Проверить, что DSN не имеет значения по умолчанию."""
    with pytest.raises(ValidationError, match="database_dsn"):
        Settings()


def test_settings_reject_non_positive_health_timeout() -> None:
    """Проверить раннюю валидацию некорректного таймаута."""
    with pytest.raises(ValidationError):
        Settings(database_dsn=DATABASE_DSN, health_check_timeout_seconds=0)


def test_settings_reject_unknown_log_level() -> None:
    """Проверить раннюю валидацию уровня логирования."""
    with pytest.raises(ValidationError):
        Settings(database_dsn=DATABASE_DSN, log_level="VERBOSE")


def test_settings_reject_inverted_pool_bounds() -> None:
    """Проверить согласованность минимального и максимального размера пула."""
    with pytest.raises(ValidationError, match="Минимальный размер пула"):
        Settings(database_dsn=DATABASE_DSN, database_pool_min_size=5, database_pool_max_size=4)
