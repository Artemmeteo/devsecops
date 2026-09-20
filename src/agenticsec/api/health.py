from typing import Annotated

from fastapi import APIRouter, Depends, Response, status

from agenticsec.config import Settings
from agenticsec.db import DatabasePool
from agenticsec.dependencies import get_database_pool, get_settings
from agenticsec.schemas import HealthResponse, HealthStatus, LivenessResponse
from agenticsec.services.health import build_health_report

router = APIRouter(tags=["health"])

DatabasePoolDependency = Annotated[DatabasePool, Depends(get_database_pool)]
SettingsDependency = Annotated[Settings, Depends(get_settings)]


@router.get("/healthz", response_model=LivenessResponse)
async def liveness() -> LivenessResponse:
    return LivenessResponse()


@router.get("/api/v1/health", response_model=HealthResponse)
async def health(
    response: Response,
    pool: DatabasePoolDependency,
    settings: SettingsDependency,
) -> HealthResponse:
    report = await build_health_report(pool, settings.health_check_timeout_seconds)
    if report.status is HealthStatus.degraded:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return report
