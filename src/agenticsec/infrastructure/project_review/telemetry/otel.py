"""Private tracing provider shared by the queue and Review application ports."""

import asyncio
import logging
import re
from collections.abc import Callable, Generator
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from threading import Thread
from uuid import UUID, uuid5

from opentelemetry import trace
from opentelemetry.context import Context
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter
from opentelemetry.sdk.trace.id_generator import RandomIdGenerator
from opentelemetry.sdk.trace.sampling import ALWAYS_ON
from pydantic import BaseModel

from agenticsec.application.ports.project_review_telemetry import (
    AttemptObservation,
    DeadLetterObservation,
    DeliveryObservation,
    DispatchObservation,
    ProjectReviewTelemetry,
)
from project_review.application.ports.telemetry import (
    ModelRequestObservation,
    OutputObservation,
    OutputStage,
    ReviewTelemetry,
    RoleObservation,
    TelemetryProvider,
    TelemetryScope,
    ToolExecutionObservation,
    ToolName,
    ToolValidationOutcome,
    WorkflowObservation,
)
from project_review.models import DataMode, ModelId, Role, Version

from .exporter import OBSERVATION_TYPE, RESOURCE, SCOPE, ReviewSpanExporter, attribute_name

_LOG = logging.getLogger(__name__)
_NAMESPACE = UUID("3e3d221c-e270-53b5-bbc3-ad172fe25c87")


def _trace_id(review_id: UUID) -> int:
    return uuid5(_NAMESPACE, str(review_id)).int


class _ReviewIds(RandomIdGenerator):
    def __init__(self) -> None:
        self.review: ContextVar[UUID] = ContextVar("review_trace_root")

    def generate_trace_id(self) -> int:
        return _trace_id(self.review.get())

    def is_trace_id_random(self) -> bool:
        return False


class OpenTelemetryReviewTelemetry(ProjectReviewTelemetry, ReviewTelemetry):
    def __init__(self, sink: SpanExporter, *, models: frozenset[str] = frozenset()) -> None:
        self._ids = _ReviewIds()
        self._active: ContextVar[trace.Span | None] = ContextVar("review_active_span", default=None)
        self._exporter = ReviewSpanExporter(sink, models)
        self._provider = TracerProvider(
            resource=RESOURCE, id_generator=self._ids, sampler=ALWAYS_ON, shutdown_on_exit=False
        )
        self._tracer = self._provider.get_tracer(SCOPE, "1")
        self._provider.add_span_processor(
            BatchSpanProcessor(
                self._exporter,
                max_queue_size=256,
                max_export_batch_size=32,
                schedule_delay_millis=1000,
                export_timeout_millis=2000,
            )
        )

    async def close(self) -> None:
        def drain() -> None:
            try:
                try:
                    self._provider.force_flush(timeout_millis=1500)
                finally:
                    self._provider.shutdown()
            except Exception:  # noqa: BLE001 - shield lifecycle from third-party SDK errors.
                _LOG.warning("review_telemetry_shutdown_failed")

        # An exporter can outlive the SDK's flush timeout (including in DNS lookup).
        thread = Thread(target=drain, daemon=True, name="review-telemetry-shutdown")
        thread.start()
        try:
            async with asyncio.timeout(2.5):
                await asyncio.to_thread(thread.join, 2.5)
        except TimeoutError:
            pass
        if thread.is_alive():
            _LOG.warning("review_telemetry_shutdown_timeout")

    @contextmanager
    def _span(
        self,
        name: str,
        *,
        root: UUID | None = None,
        observation_type: str = "span",
        **fields: str | int | None,
    ) -> Generator[Callable[[BaseModel], None] | None]:
        context = Context()
        parent = self._active.get()
        if root is None:
            if parent is None:
                yield None
                return
            context = trace.set_span_in_context(parent, context)
        attributes = {attribute_name(k): v for k, v in fields.items() if v is not None}
        attributes[OBSERVATION_TYPE] = observation_type
        token = self._ids.review.set(root) if root is not None else None
        try:
            span = self._tracer.start_span(name, context=context, attributes=attributes)
        finally:
            if token is not None:
                self._ids.review.reset(token)
        with trace.use_span(
            span, end_on_exit=True, record_exception=False, set_status_on_exception=False
        ):
            active = self._active.set(span)

            def record(value: BaseModel) -> None:
                for key, item in value.model_dump(exclude_none=True).items():
                    span.set_attribute(attribute_name(key), item)

            try:
                yield record
            finally:
                self._active.reset(active)

    def dispatch(
        self, *, review_id: UUID, dispatch_generation: int, outbox_wait_ms: int | None
    ) -> TelemetryScope[DispatchObservation]:
        return self._span(
            "review.dispatch",
            root=review_id,
            dispatch_generation=dispatch_generation,
            outbox_wait_ms=outbox_wait_ms,
        )

    def delivery(
        self, *, review_id: UUID, dispatch_generation: int, publish_to_receive_ms: int | None
    ) -> TelemetryScope[DeliveryObservation]:
        return self._span(
            "review.delivery",
            root=review_id,
            dispatch_generation=dispatch_generation,
            publish_to_receive_ms=publish_to_receive_ms,
        )

    def attempt(
        self, *, review_id: UUID, dispatch_generation: int, attempt_count: int
    ) -> TelemetryScope[AttemptObservation]:
        parent = self._active.get()
        same_review = parent is not None and parent.get_span_context().trace_id == _trace_id(
            review_id
        )
        return self._span(
            "review.attempt",
            root=None if same_review else review_id,
            dispatch_generation=dispatch_generation,
            attempt_count=attempt_count,
        )

    def dlq(
        self, *, review_id: UUID, dispatch_generation: int
    ) -> TelemetryScope[DeadLetterObservation]:
        return self._span("review.dlq", root=review_id, dispatch_generation=dispatch_generation)

    def workflow(
        self, *, data_mode: DataMode | None, workflow_version: Version
    ) -> TelemetryScope[WorkflowObservation]:
        return self._span("review.workflow", data_mode=data_mode, workflow_version=workflow_version)

    def role(
        self, *, role: Role, provider: TelemetryProvider, model_id: ModelId, prompt_version: Version
    ) -> TelemetryScope[RoleObservation]:
        return self._span(
            "review.role",
            role=role,
            provider=provider,
            prompt_version=prompt_version,
            model_id=model_id,
        )

    def model_request(
        self, *, role: Role, provider: TelemetryProvider, model_id: ModelId
    ) -> TelemetryScope[ModelRequestObservation]:
        return self._span(
            "review.model_request",
            observation_type="generation",
            role=role,
            provider=provider,
            model_id=model_id,
        )

    def _trusted_tool(self, tool: ToolName) -> bool:
        if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_-]{0,63}", tool):
            return False
        self._exporter.trusted_tools.add(tool)
        return True

    def tool_execution(
        self, *, role: Role, tool: ToolName
    ) -> TelemetryScope[ToolExecutionObservation]:
        if not self._trusted_tool(tool):
            return nullcontext()
        return self._span("review.tool", observation_type="tool", role=role, tool=tool)

    def tool_validation_error(
        self, *, role: Role, tool: ToolName, outcome: ToolValidationOutcome
    ) -> None:
        if self._trusted_tool(tool):
            with self._span("review.tool_validation", role=role, tool=tool, outcome=outcome):
                pass

    def output(self, *, stage: OutputStage) -> TelemetryScope[OutputObservation]:
        return self._span("review.output", stage=stage)
