from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ApiModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LivenessResponse(ApiModel):
    status: Literal["ok"] = "ok"


class VersionResponse(ApiModel):
    application: str
    version: str


class ComponentStatus(StrEnum):
    available = "available"
    unavailable = "unavailable"


class HealthStatus(StrEnum):
    healthy = "healthy"
    degraded = "degraded"


class ComponentHealth(ApiModel):
    status: ComponentStatus
    version: str | None
    response_time_ms: float = Field(ge=0)
    message: str


class HealthResponse(ApiModel):
    status: HealthStatus
    components: dict[str, ComponentHealth]
