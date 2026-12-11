"""Recording Review observer for delivery and lease tests."""

from contextlib import contextmanager
from contextvars import ContextVar

from agenticsec.application.ports.project_review_telemetry import NoOpProjectReviewTelemetry


class RecordingTelemetry(NoOpProjectReviewTelemetry):
    def __init__(self):
        self.active = ContextVar("active_review_scopes", default=())
        self.observations = []

    @contextmanager
    def _scope(self, name, fields):
        token = self.active.set((*self.active.get(), name))
        try:
            yield lambda result: self.observations.append((name, fields, result))
        finally:
            self.active.reset(token)

    def dispatch(self, **fields):
        return self._scope("dispatch", fields)

    def delivery(self, **fields):
        return self._scope("delivery", fields)

    def attempt(self, **fields):
        return self._scope("attempt", fields)

    def dlq(self, **fields):
        return self._scope("dlq", fields)
