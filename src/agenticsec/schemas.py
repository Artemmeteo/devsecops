from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ApiModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LivenessResponse(ApiModel):
    status: Literal["ok"] = Field(default="ok", description="The process accepts requests")


class VersionResponse(ApiModel):
    application: str = Field(description="Application name", examples=["AgenticSec"])
    version: str = Field(description="Installed package version", examples=["1.2.3"])


class ComponentStatus(StrEnum):
    available = "available"
    unavailable = "unavailable"


class HealthStatus(StrEnum):
    healthy = "healthy"
    degraded = "degraded"


class ComponentHealth(ApiModel):
    status: ComponentStatus = Field(description="Component availability")
    version: str | None = Field(
        description="Component version, or null if it is unavailable", examples=["17.6"]
    )
    response_time_ms: float = Field(ge=0, description="Check duration, ms", examples=[1.247])
    message: str = Field(description="Human-readable message", examples=["PostgreSQL is available"])


class HealthResponse(ApiModel):
    status: HealthStatus = Field(
        description="healthy if all components are available, otherwise degraded"
    )
    components: dict[str, ComponentHealth] = Field(description="Check results per component")
