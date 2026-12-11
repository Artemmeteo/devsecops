"""Project Review process observer contracts. Importable without the telemetry extra."""

from typing import Protocol

from agenticsec.application.ports.project_review_telemetry import (
    NoOpProjectReviewTelemetry,
    ProjectReviewTelemetry,
)
from project_review.application.ports.telemetry import NoOpReviewTelemetry, ReviewTelemetry


class ProcessReviewTelemetry(ProjectReviewTelemetry, ReviewTelemetry, Protocol):
    """Observer shared by delivery, execution, workflow and the model roles."""


class NoOpProcessTelemetry(NoOpProjectReviewTelemetry, NoOpReviewTelemetry):
    """Default observer for Review processes."""
