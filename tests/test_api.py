import re
from importlib.metadata import version

from httpx import AsyncClient


async def test_liveness_returns_ok_without_dependency_details(client: AsyncClient) -> None:
    """Check the fast liveness endpoint."""
    response = await client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


async def test_version_uses_installed_package_metadata(client: AsyncClient) -> None:
    """Check the single source of the app version."""
    response = await client.get("/api/v1/version")

    assert response.status_code == 200
    assert response.json() == {
        "application": "AgenticSec Test",
        "version": version("agenticsec"),
    }


async def test_health_returns_component_version_and_latency(client: AsyncClient) -> None:
    """Check a successful end-to-end health report."""
    response = await client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "healthy",
        "components": {
            "postgresql": {
                "status": "available",
                "version": "17.6",
                "response_time_ms": response.json()["components"]["postgresql"]["response_time_ms"],
                "message": "PostgreSQL is available",
            }
        },
    }
    assert response.json()["components"]["postgresql"]["response_time_ms"] >= 0


async def test_health_returns_503_when_postgres_unavailable(
    unavailable_database_client: AsyncClient,
) -> None:
    """Check the degraded report without leaking technical details."""
    response = await unavailable_database_client.get("/api/v1/health")

    assert response.status_code == 503
    postgres = response.json()["components"]["postgresql"]
    assert response.json()["status"] == "degraded"
    assert postgres["status"] == "unavailable"
    assert postgres["version"] is None
    assert postgres["message"] == "PostgreSQL is unavailable"
    assert "connection refused" not in response.text


async def test_every_response_contains_request_id(client: AsyncClient) -> None:
    """Check the request correlation ID."""
    response = await client.get("/healthz")

    assert re.fullmatch(r"[0-9a-f]{32}", response.headers["X-Request-ID"])


async def test_unhandled_error_returns_500_with_request_id(
    failing_route_client: AsyncClient,
) -> None:
    """Check a stable response without technical details on an unhandled error."""
    response = await failing_route_client.get("/boom")

    assert response.status_code == 500
    assert response.json() == {"detail": "Internal Server Error"}
    assert re.fullmatch(r"[0-9a-f]{32}", response.headers["X-Request-ID"])


async def test_openapi_documents_unavailable_health_response(client: AsyncClient) -> None:
    """Check that the API schema documents the 503 readiness response."""
    response = await client.get("/openapi.json")

    responses = response.json()["paths"]["/api/v1/health"]["get"]["responses"]
    assert set(responses) == {"200", "503"}
