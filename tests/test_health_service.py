"""Проверить сервис расширенного health-отчёта."""

from agenticsec.schemas import ComponentStatus, HealthStatus
from agenticsec.services.health import build_health_report, check_postgres
from tests.fakes import (
    ClosedDatabasePool,
    HealthyDatabasePool,
    InvalidVersionDatabasePool,
    UnavailableDatabasePool,
)


async def test_check_postgres_returns_version_for_available_database() -> None:
    """Проверить успешную проверку PostgreSQL."""
    result = await check_postgres(HealthyDatabasePool("16.9"), timeout_seconds=1)

    assert result.status is ComponentStatus.available
    assert result.version == "16.9"
    assert result.response_time_ms >= 0


async def test_check_postgres_hides_connection_error() -> None:
    """Проверить безопасный контракт ошибки PostgreSQL."""
    result = await check_postgres(UnavailableDatabasePool(), timeout_seconds=1)

    assert result.status is ComponentStatus.unavailable
    assert result.version is None
    assert result.message == "PostgreSQL недоступен"


async def test_check_postgres_reports_unavailable_when_pool_closed() -> None:
    """Проверить, что клиентская ошибка драйвера даёт статус недоступности."""
    result = await check_postgres(ClosedDatabasePool(), timeout_seconds=1)

    assert result.status is ComponentStatus.unavailable
    assert result.message == "PostgreSQL недоступен"


async def test_check_postgres_rejects_invalid_version_type() -> None:
    """Проверить обработку неожиданного ответа драйвера."""
    result = await check_postgres(InvalidVersionDatabasePool(), timeout_seconds=1)

    assert result.status is ComponentStatus.unavailable
    assert result.message == "PostgreSQL вернул некорректный ответ"


async def test_build_health_report_degrades_when_database_unavailable() -> None:
    """Проверить агрегацию статуса недоступного компонента."""
    report = await build_health_report(UnavailableDatabasePool(), timeout_seconds=1)

    assert report.status is HealthStatus.degraded


async def test_build_health_report_is_healthy_when_database_available() -> None:
    """Проверить агрегацию статуса доступного компонента."""
    report = await build_health_report(HealthyDatabasePool(), timeout_seconds=1)

    assert report.status is HealthStatus.healthy
