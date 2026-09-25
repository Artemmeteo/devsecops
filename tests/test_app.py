import pytest

from agenticsec.app import get_app

DATABASE_DSN = "postgresql://user:password@localhost:5432/database"


def test_get_app_reads_settings_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверить, что точка входа uvicorn берёт настройки из переменных окружения."""
    monkeypatch.setenv("AGENTICSEC_DATABASE_DSN", DATABASE_DSN)

    application = get_app()

    assert application.state.settings.database_dsn.unicode_string() == DATABASE_DSN
