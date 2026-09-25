from agenticsec.schemas import ComponentStatus, HealthStatus
from agenticsec.services.health import build_health_report, check_postgres
from tests.fakes import (
    ClosedDatabasePool,
    HealthyDatabasePool,
    InvalidVersionDatabasePool,
    ProtocolErrorDatabasePool,
    SlowDatabasePool,
    UnavailableDatabasePool,
)


async def test_check_postgres_returns_version_for_available_database() -> None:
    """Check a successful PostgreSQL check."""
    result = await check_postgres(HealthyDatabasePool("16.9"), timeout_seconds=1)

    assert result.status is ComponentStatus.available
    assert result.version == "16.9"
    assert result.response_time_ms >= 0


async def test_check_postgres_hides_connection_error() -> None:
    """Check the safe PostgreSQL error contract."""
    result = await check_postgres(UnavailableDatabasePool(), timeout_seconds=1)

    assert result.status is ComponentStatus.unavailable
    assert result.version is None
    assert result.message == "PostgreSQL is unavailable"


async def test_check_postgres_reports_unavailable_when_pool_closed() -> None:
    """Check that a driver client error gives the unavailable status."""
    result = await check_postgres(ClosedDatabasePool(), timeout_seconds=1)

    assert result.status is ComponentStatus.unavailable
    assert result.message == "PostgreSQL is unavailable"


async def test_check_postgres_reports_unavailable_on_protocol_error() -> None:
    """Check that an internal driver error gives the unavailable status."""
    result = await check_postgres(ProtocolErrorDatabasePool(), timeout_seconds=1)

    assert result.status is ComponentStatus.unavailable
    assert result.message == "PostgreSQL is unavailable"


async def test_check_postgres_reports_unavailable_on_timeout() -> None:
    """Check that a slow PostgreSQL gives the unavailable status."""
    result = await check_postgres(SlowDatabasePool(), timeout_seconds=0.01)

    assert result.status is ComponentStatus.unavailable
    assert result.message == "PostgreSQL is unavailable"


async def test_check_postgres_rejects_invalid_version_type() -> None:
    """Check handling of an unexpected driver response."""
    result = await check_postgres(InvalidVersionDatabasePool(), timeout_seconds=1)

    assert result.status is ComponentStatus.unavailable
    assert result.message == "PostgreSQL returned an invalid response"


async def test_build_health_report_degrades_when_database_unavailable() -> None:
    """Check status aggregation for an unavailable component."""
    report = await build_health_report(UnavailableDatabasePool(), timeout_seconds=1)

    assert report.status is HealthStatus.degraded


async def test_build_health_report_is_healthy_when_database_available() -> None:
    """Check status aggregation for an available component."""
    report = await build_health_report(HealthyDatabasePool(), timeout_seconds=1)

    assert report.status is HealthStatus.healthy
