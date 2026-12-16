"""Fail-closed OTLP/HTTP export of the technical Project Review vocabulary."""

import logging
import math
from collections.abc import Sequence
from http.client import HTTPConnection, HTTPSConnection
from urllib.parse import urlsplit

from opentelemetry.exporter.otlp.proto.common.trace_encoder import encode_spans
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan
from opentelemetry.sdk.trace.export import SpanExporter, SpanExportResult
from opentelemetry.trace import SpanKind, StatusCode
from pydantic import BaseModel, ValidationError

from agenticsec.application.ports.project_review_telemetry import (
    AttemptObservation,
    DeadLetterObservation,
    DeliveryObservation,
    DispatchObservation,
)
from project_review.application.ports.telemetry import (
    ModelRequestObservation,
    OutputObservation,
    RoleObservation,
    ToolExecutionObservation,
    WorkflowObservation,
)

_LOG = logging.getLogger(__name__)
SCOPE = "agenticsec.project_review"
RESOURCE = Resource({"service.name": "agenticsec-project-review"})
OBSERVATION_TYPE = "langfuse.observation.type"
MODEL = "gen_ai.request.model"
TOKEN_KEYS = {
    "input_tokens": "gen_ai.usage.input_tokens",
    "output_tokens": "gen_ai.usage.output_tokens",
}
_PATH = "/api/public/otel/v1/traces"

# Start fields and completion contracts are deliberately specific to each span.
_TIMING = {"status", "duration_ms"}
_RESULT = {"outcome", "duration_seconds"}
_SCHEMAS: dict[str, tuple[set[str], set[str], type[BaseModel] | None]] = {
    "review.dispatch": (
        {"dispatch_generation", "outbox_wait_ms"},
        _TIMING | {"publish_outcome", "confirm_wait_ms", "settlement"},
        DispatchObservation,
    ),
    "review.delivery": (
        {"dispatch_generation", "publish_to_receive_ms"},
        _TIMING | {"disposition"},
        DeliveryObservation,
    ),
    "review.attempt": (
        {"dispatch_generation", "attempt_count"},
        _TIMING | {"renewal", "completion", "failure", "retry"},
        AttemptObservation,
    ),
    "review.dlq": ({"dispatch_generation"}, _TIMING | {"finalization"}, DeadLetterObservation),
    "review.workflow": (
        {"data_mode", "workflow_version"},
        _RESULT | {"processed_groups", "deferred_groups", "error_code"},
        WorkflowObservation,
    ),
    "review.role": (
        {"role", "provider", "model_id", "prompt_version"},
        _RESULT | {"requests", "tool_calls", "error_code"},
        RoleObservation,
    ),
    "review.model_request": (
        {"role", "provider", "model_id"},
        _RESULT | {"input_tokens", "output_tokens", "charged_tokens", "error_code"},
        ModelRequestObservation,
    ),
    "review.tool": ({"role", "tool"}, _RESULT, ToolExecutionObservation),
    "review.tool_validation": ({"role", "tool", "outcome"}, set(), None),
    "review.output": ({"stage"}, _RESULT, OutputObservation),
}
_VALUES = {
    "role": {"evidence_verifier", "recommendation_writer"},
    "provider": {"openrouter", "education_gateway"},
    "stage": {"validation", "processing"},
    "data_mode": {"metadata_only", "approved_excerpts"},
    "outcome": {"invalid_arguments"},
}
_OPTIONAL_WAITS = {"outbox_wait_ms", "publish_to_receive_ms"}
_LANGFUSE_TYPES = {"review.model_request": "generation", "review.tool": "tool"}


def attribute_name(field: str) -> str:
    if field == "model_id":
        return MODEL
    return TOKEN_KEYS.get(field, f"review.{field}")


class ReviewSpanExporter(SpanExporter):
    def __init__(self, sink: SpanExporter, models: frozenset[str]) -> None:
        self._sink = sink
        self._models = models
        # Only ToolName values supplied by the registered-tool hook enter this set.
        self.trusted_tools: set[str] = set()

    def _allowed(self, span: ReadableSpan) -> bool:
        scope = span.instrumentation_scope
        ctx = span.get_span_context()
        if (
            span.name not in _SCHEMAS
            or scope is None
            or scope.name != SCOPE
            or scope.version != "1"
            or scope.attributes
            or scope.schema_url
            or span.resource != RESOURCE
            or span.events
            or span.links
            or span.dropped_attributes
            or span.dropped_events
            or span.dropped_links
            or span.status.description is not None
            or span.status.status_code != StatusCode.UNSET
            or span.kind != SpanKind.INTERNAL
            or ctx is None
            or not ctx.is_valid
            or ctx.trace_state
            or (span.parent and (span.parent.trace_state or span.parent.is_remote))
        ):
            return False
        attrs = dict(span.attributes or {})
        if attrs.pop(OBSERVATION_TYPE, None) != _LANGFUSE_TYPES.get(span.name, "span"):
            return False
        start_fields, finish_fields, observation = _SCHEMAS[span.name]
        for field in start_fields:
            key = attribute_name(field)
            if field in _OPTIONAL_WAITS and key not in attrs:
                continue
            value = attrs.pop(key, None)
            if field == "model_id":
                valid = type(value) is str and value in self._models
            elif field == "tool":
                valid = type(value) is str and value in self.trusted_tools
            elif field in _VALUES:
                valid = type(value) is str and value in _VALUES[field]
            else:
                minimum = 0 if field in _OPTIONAL_WAITS else 1
                valid = type(value) is int and minimum <= value < 2**63
            if not valid:
                return False
        if observation is None:
            return not attrs
        # Validate the wire fields against the same strict, extra-forbidden completion
        # model that the workflow writes. Raw SDK objects never reach the observer.
        fields = {}
        for field in finish_fields:
            key = attribute_name(field)
            if key in attrs:
                value = attrs.pop(key)
                if type(value) not in (str, int, float):
                    return False
                if isinstance(value, float) and (not math.isfinite(value) or value < 0):
                    return False
                if isinstance(value, int) and not 0 <= value < 2**63:
                    return False
                fields[field] = value
        if attrs or ("status" in finish_fields and not _TIMING <= fields.keys()):
            return False
        try:
            observation.model_validate(fields, strict=True)
        except ValidationError:
            return False
        return True

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        try:
            batch = tuple(span for span in spans if self._allowed(span))
            if batch:
                return self._sink.export(batch)
        except Exception:  # noqa: BLE001 - never log exporter exceptions, headers or OTLP bodies.
            _LOG.warning("review_telemetry_export_failed")
            return SpanExportResult.FAILURE
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        self._sink.shutdown()


class LangfuseHTTPExporter(SpanExporter):
    """Send OTLP protobuf without redirects, response-body logging or ambient headers."""

    def __init__(self, endpoint: str, project_id: str, secret_key: str) -> None:
        url = urlsplit(endpoint)
        if (
            not url.hostname
            or not (
                url.scheme == "https"
                or (url.scheme == "http" and url.hostname in {"localhost", "127.0.0.1", "::1"})
            )
            or url.username is not None
            or url.password is not None
            or url.path != _PATH
            or url.query
            or url.fragment
            or not all(
                value
                and value.isascii()
                and value.isprintable()
                and not any(c.isspace() for c in value)
                for value in (project_id, secret_key)
            )
        ):
            raise ValueError("review_telemetry_invalid_config")
        self._host = url.hostname
        self._port = url.port
        self._connection = HTTPSConnection if url.scheme == "https" else HTTPConnection
        self._headers = {
            "Authorization": f"Bearer {secret_key}",
            "langfuse-project-id": project_id,
            "Content-Type": "application/x-protobuf",
            "x-langfuse-ingestion-version": "4",
        }

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        data = encode_spans(spans).SerializeToString()
        connection = self._connection(self._host, self._port, timeout=2)
        connection.set_debuglevel(0)
        try:
            connection.request("POST", _PATH, body=data, headers=self._headers)
            with connection.getresponse() as response:
                if response.status == 200:
                    return SpanExportResult.SUCCESS
        finally:
            connection.close()
        _LOG.warning("review_telemetry_export_failed")
        return SpanExportResult.FAILURE
