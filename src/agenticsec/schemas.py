from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ApiModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LivenessResponse(ApiModel):
    status: Literal["ok"] = Field(default="ok", description="Процесс принимает запросы")


class VersionResponse(ApiModel):
    application: str = Field(description="Название приложения", examples=["AgenticSec"])
    version: str = Field(description="Версия установленного пакета", examples=["0.1.0"])


class ComponentStatus(StrEnum):
    available = "available"
    unavailable = "unavailable"


class HealthStatus(StrEnum):
    healthy = "healthy"
    degraded = "degraded"


class ComponentHealth(ApiModel):
    status: ComponentStatus = Field(description="Доступность компонента")
    version: str | None = Field(
        description="Версия компонента или null, если он недоступен", examples=["17.6"]
    )
    response_time_ms: float = Field(ge=0, description="Время проверки, мс", examples=[1.247])
    message: str = Field(description="Сообщение для человека", examples=["PostgreSQL доступен"])


class HealthResponse(ApiModel):
    status: HealthStatus = Field(
        description="healthy, если все компоненты доступны, иначе degraded"
    )
    components: dict[str, ComponentHealth] = Field(description="Результаты проверки по компонентам")
