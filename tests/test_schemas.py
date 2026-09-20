"""Проверить Pydantic-контракты API."""

import pytest
from pydantic import ValidationError

from agenticsec.schemas import ComponentHealth, ComponentStatus, LivenessResponse


def test_liveness_forbids_unknown_fields() -> None:
    """Проверить запрет незадокументированных полей."""
    with pytest.raises(ValidationError):
        LivenessResponse.model_validate({"status": "ok", "database": "up"})


def test_component_health_rejects_negative_latency() -> None:
    """Проверить неотрицательность времени ответа."""
    with pytest.raises(ValidationError):
        ComponentHealth(
            status=ComponentStatus.available,
            version="17.6",
            response_time_ms=-1,
            message="PostgreSQL доступен",
        )
