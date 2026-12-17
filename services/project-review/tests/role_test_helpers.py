from collections.abc import Callable, Generator
from contextlib import contextmanager
from typing import Literal

from pydantic_ai.messages import ModelMessage, ModelRequest, ToolReturnPart, UserPromptPart

from project_review import models as m
from project_review.application.ports.telemetry import (
    ModelRequestObservation,
    NoOpReviewTelemetry,
    OutputObservation,
    OutputStage,
    RoleObservation,
    TelemetryProvider,
    TelemetryScope,
)

type TelemetryStep = Literal["open", "enter", "record", "close"]


class RecordingTelemetry(NoOpReviewTelemetry):
    def __init__(self, fail_at: TelemetryStep | None = None) -> None:
        self.fail_at = fail_at
        self.steps: list[TelemetryStep] = []
        self.roles: list[tuple[m.Role, TelemetryProvider, str, int]] = []
        self.role_observations: list[RoleObservation] = []

    def _step(self, step: TelemetryStep) -> None:
        self.steps.append(step)
        if self.fail_at == step:
            raise RuntimeError

    @contextmanager
    def _scope[T](self, observations: list[T]) -> Generator[Callable[[T], None]]:
        def write(observation: T) -> None:
            self._step("record")
            observations.append(observation)

        self._step("enter")
        yield write
        self._step("close")

    def role(
        self,
        *,
        role: m.Role,
        provider: TelemetryProvider,
        model_id: m.ModelId,
        prompt_version: m.Version,
    ) -> TelemetryScope[RoleObservation]:
        self._step("open")
        self.roles.append((role, provider, model_id, prompt_version))
        return self._scope(self.role_observations)


class TracingTelemetry(RecordingTelemetry):
    def __init__(self, fail_at: TelemetryStep | None = None) -> None:
        super().__init__(fail_at)
        self.events: list[OutputStage | Literal["model_request"]] = []
        self.model_requests: list[tuple[m.Role, TelemetryProvider, str]] = []
        self.model_observations: list[ModelRequestObservation] = []
        self.output_observations: list[OutputObservation] = []

    def model_request(
        self, *, role: m.Role, provider: TelemetryProvider, model_id: m.ModelId
    ) -> TelemetryScope[ModelRequestObservation]:
        self._step("open")
        self.events.append("model_request")
        self.model_requests.append((role, provider, model_id))
        return self._scope(self.model_observations)

    def output(self, *, stage: OutputStage) -> TelemetryScope[OutputObservation]:
        self._step("open")
        self.events.append(stage)
        return self._scope(self.output_observations)


def request_parts[Part: (UserPromptPart, ToolReturnPart)](
    messages: list[ModelMessage], kind: type[Part]
) -> list[Part]:
    return [
        part
        for message in messages
        if isinstance(message, ModelRequest)
        for part in message.parts
        if isinstance(part, kind)
    ]
