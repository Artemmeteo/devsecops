import asyncio
import json
import logging
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import timedelta
from functools import wraps
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from textwrap import dedent
from threading import Event, Thread
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

pytest.importorskip("opentelemetry.sdk.trace", reason="requires project-review-telemetry")

from opentelemetry import trace
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import Event as SpanEvent
from opentelemetry.sdk.trace import ReadableSpan
from opentelemetry.sdk.trace.export import SpanExportResult
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.sdk.util.instrumentation import InstrumentationScope
from opentelemetry.trace import Link, NonRecordingSpan, SpanContext, Status, StatusCode, TraceState
from project_review.application.ports.telemetry import (
    ModelRequestObservation,
    OutputObservation,
    RoleObservation,
    ToolExecutionObservation,
    ToolName,
    WorkflowObservation,
)

from agenticsec.application.ports.project_review_telemetry import (
    AttemptObservation,
    DeadLetterObservation,
    DeliveryObservation,
    DispatchObservation,
    track,
)
from agenticsec.bootstrap.project_review import _telemetry
from agenticsec.infrastructure.project_review.telemetry import NoOpProcessTelemetry
from agenticsec.infrastructure.project_review.telemetry import exporter as wire
from agenticsec.infrastructure.project_review.telemetry.otel import OpenTelemetryReviewTelemetry

ROLE = dict(role="evidence_verifier", provider="openrouter", model_id="test/model")
MODEL_IDS = frozenset({"test/model"})
OK = dict(duration_seconds=0.1, outcome="completed")
MARKER = "private-marker"


async def test_exports_numeric_budget_charge_and_safe_deadline_code():
    sink = InMemorySpanExporter()
    telemetry = OpenTelemetryReviewTelemetry(sink, models=MODEL_IDS)
    try:
        with telemetry.attempt(
            review_id=uuid4(), dispatch_generation=1, attempt_count=1
        ) as attempt:
            with telemetry.model_request(**ROLE) as record:
                record(
                    ModelRequestObservation(
                        duration_seconds=0.1,
                        outcome="failed",
                        charged_tokens=4661,
                        error_code="review_deadline_exhausted",
                    )
                )
            attempt(AttemptObservation(status="completed"))
    finally:
        await telemetry.close()
    (span,) = (span for span in sink.get_finished_spans() if span.name == "review.model_request")
    assert span.attributes["review.charged_tokens"] == 4661
    assert span.attributes["review.error_code"] == "review_deadline_exhausted"


async def test_trace_follows_review_across_process_providers_attempts_and_tasks():
    sinks = [InMemorySpanExporter() for _ in range(3)]
    sender, worker, dlq = [OpenTelemetryReviewTelemetry(s, models=MODEL_IDS) for s in sinks]
    review_id = uuid4()
    foreign = SpanContext(11, 12, True, trace_state=TraceState([("foreign", MARKER)]))
    fields = dict(review_id=review_id, dispatch_generation=1)

    async def workflow():
        with worker.workflow(data_mode="metadata_only", workflow_version=1) as record:
            with worker.role(**ROLE, prompt_version=2) as role:
                with worker.model_request(**ROLE) as request:
                    request(ModelRequestObservation(**OK, input_tokens=12, output_tokens=7))
                tool_fields = dict(role="evidence_verifier", tool=ToolName("get_finding"))
                with worker.tool_execution(**tool_fields) as tool:
                    tool(ToolExecutionObservation(outcome="ok", duration_seconds=0.01))
                worker.tool_validation_error(**tool_fields, outcome="invalid_arguments")
                for stage in ("validation", "processing"):
                    with worker.output(stage=stage) as output:
                        output(OutputObservation(**OK))
                role(RoleObservation(**OK, requests=1, tool_calls=1))
            record(WorkflowObservation(**OK, processed_groups=1, deferred_groups=0))

    try:
        with trace.use_span(NonRecordingSpan(foreign)):
            with sender.dispatch(**fields, outbox_wait_ms=5) as record:
                record(DispatchObservation(status="completed", publish_outcome="confirmed"))
            for generation in (1, 2):
                fields["dispatch_generation"] = generation
                with worker.delivery(**fields, publish_to_receive_ms=None) as record:
                    with worker.attempt(**fields, attempt_count=generation) as attempt:
                        await asyncio.create_task(workflow())
                        attempt(AttemptObservation(status="completed"))
                    record(DeliveryObservation(status="completed", disposition="ack"))
            with dlq.dlq(**fields) as record:
                record(DeadLetterObservation(status="completed", finalization="finished"))
            assert trace.get_current_span().get_span_context() == foreign
            with sender.dispatch(
                review_id=uuid4(), dispatch_generation=1, outbox_wait_ms=None
            ) as record:
                record(DispatchObservation(status="completed"))
    finally:
        await asyncio.gather(sender.close(), worker.close(), dlq.close())

    first, other = sinks[0].get_finished_spans()
    assert first.context.trace_id not in {foreign.trace_id, other.context.trace_id}
    spans = (first, *sinks[1].get_finished_spans(), *sinks[2].get_finished_spans())
    assert len(spans) == 20
    assert {s.context.trace_id for s in spans} == {first.context.trace_id}
    names = {s.context.span_id: s.name for s in spans}
    assert len(names) == len(spans)
    parents = {
        "review.attempt": "review.delivery",
        "review.workflow": "review.attempt",
        "review.role": "review.workflow",
        "review.tool": "review.role",
        "review.tool_validation": "review.role",
        "review.model_request": "review.role",
        "review.output": "review.role",
    }
    for span in spans:
        assert (names[span.parent.span_id] if span.parent else None) == parents.get(span.name)
        assert not span.events and not span.links
        if span.name == "review.model_request":
            assert span.attributes[wire.OBSERVATION_TYPE] == "generation"
            assert span.attributes["gen_ai.usage.input_tokens"] == 12
            assert span.attributes["gen_ai.usage.output_tokens"] == 7
        else:
            assert not set(wire.TOKEN_KEYS.values()) & span.attributes.keys()
        if span.name == "review.tool":
            assert span.attributes[wire.OBSERVATION_TYPE] == "tool"
            assert span.attributes["review.tool"] == "get_finding"


async def test_export_filter_rejects_unexpected_fields_and_metadata_in_a_mixed_batch():
    sink = InMemorySpanExporter()
    gate = wire.ReviewSpanExporter(sink, MODEL_IDS)
    ctx = SpanContext(123, 456, False)
    attrs = {
        wire.OBSERVATION_TYPE: "generation",
        "review.role": ROLE["role"],
        "review.provider": ROLE["provider"],
        wire.MODEL: ROLE["model_id"],
        "review.duration_seconds": 0.1,
        "review.outcome": "completed",
    }
    defaults = dict(
        name="review.model_request",
        context=ctx,
        resource=wire.RESOURCE,
        instrumentation_scope=InstrumentationScope(wire.SCOPE, "1"),
        attributes=attrs,
    )
    valid = ReadableSpan(**defaults)
    changes = [
        {"name": MARKER},
        {"instrumentation_scope": InstrumentationScope(MARKER, "1")},
        {"instrumentation_scope": InstrumentationScope(wire.SCOPE, "1", attributes={"x": MARKER})},
        {"instrumentation_scope": InstrumentationScope(wire.SCOPE, "1", schema_url=MARKER)},
        {"resource": Resource({"service.name": "agenticsec-project-review", "path": MARKER})},
        {"resource": Resource(wire.RESOURCE.attributes, schema_url=MARKER)},
        {"events": [SpanEvent("exception", {"message": MARKER})]},
        {"links": [Link(ctx, {"secret": MARKER})]},
        {"status": Status(StatusCode.ERROR, MARKER)},
        {"context": SpanContext(123, 456, False, trace_state=TraceState([("x", MARKER)]))},
        {"attributes": attrs | {wire.MODEL: MARKER}},
        {"attributes": attrs | {"review.outcome": MARKER}},
        {"attributes": attrs | {"gen_ai.usage.input_tokens": True}},
        {"attributes": attrs | {"gen_ai.usage.input_tokens": "12"}},
        {"attributes": attrs | {"gen_ai.usage.output_tokens": -1}},
        {"attributes": attrs | {"review.duration_seconds": float("inf")}},
        {"attributes": attrs | {"review.tool_calls": 1}},
        {"attributes": attrs | {"gen_ai.prompt": MARKER}},
        {"attributes": {k: v for k, v in attrs.items() if k != "review.role"}},
        {
            "name": "review.tool",
            "attributes": {
                wire.OBSERVATION_TYPE: "tool",
                "review.role": ROLE["role"],
                "review.tool": MARKER,
                "review.duration_seconds": 1.0,
                "review.outcome": "ok",
            },
        },
    ]
    assert (
        gate.export([ReadableSpan(**(defaults | change)) for change in changes] + [valid])
        == SpanExportResult.SUCCESS
    )
    assert sink.get_finished_spans() == (valid,)


_PRIVATE = {
    "arguments": "probe-private-arguments",
    "finding_context": "probe-private-rule-description",
    "excerpt": "probe-private-excerpt",
    "path": "probe-private-path.py",
    "response": "probe-private-model-response",
    "exception": "probe-private-exception",
    "fingerprint": "hmac-sha256:synthetic:" + "ef" * 32,
    "otlp_response": MARKER + "-body",
    "response_header": MARKER + "-response-header",
    "request_key": MARKER + "-key",
}


def check_private(data):
    for field, marker in _PRIVATE.items():
        if marker.encode() in data:
            pytest.fail(f"private field: {field}", pytrace=False)


@dataclass(repr=False)
class Receiver:
    url: str
    received: Event
    release: Event
    packets: list
    statuses: list


@pytest.fixture
def receiver():
    packets = []
    statuses = []
    release = Event()
    received = Event()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            data = self.rfile.read(int(self.headers["Content-Length"]))
            packets.append((self.path, self.headers, data))
            received.set()
            status = statuses.pop(0) if statuses else 200
            if status == "hang":
                release.wait(8)
                return
            body = _PRIVATE["otlp_response"].encode() if status != 200 else b""
            self.send_response(status)
            self.send_header("X-Diagnostic", _PRIVATE["response_header"])
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            yield Receiver(
                url=f"http://127.0.0.1:{server.server_port}/api/public/otel/v1/traces",
                received=received,
                packets=packets,
                statuses=statuses,
                release=release,
            )
        finally:
            release.set()
            server.shutdown()
            thread.join(2)


def configure_receiver(monkeypatch, receiver, enabled):
    monkeypatch.setenv("AGENTICSEC_REVIEW_TELEMETRY_ENABLED", enabled)
    monkeypatch.setenv("AGENTICSEC_REVIEW_OTLP_ENDPOINT", receiver.url)
    monkeypatch.setenv("LANGFUSE_PROJECT_ID", "test-project")
    monkeypatch.setenv("LANGFUSE_SECRET_KEY", _PRIVATE["request_key"])


@pytest.mark.parametrize(
    "enabled,status", [("true", 200), ("true", 401), ("true", 503), ("false", 200)]
)
async def test_direct_otlp_protobuf_and_response_privacy(
    monkeypatch, receiver, caplog, capsys, enabled, status
):
    configure_receiver(monkeypatch, receiver, enabled)
    receiver.statuses.append(status)
    caplog.set_level(logging.DEBUG)
    async with _telemetry() as observer:
        with track(
            lambda: observer.dlq(review_id=uuid4(), dispatch_generation=3), DeadLetterObservation()
        ) as obs:
            obs.finalization = "failed"
    if enabled == "false":
        if receiver.packets:
            pytest.fail("unexpected OTLP HTTP POST", pytrace=False)
        return
    if len(receiver.packets) != 1:
        pytest.fail("invalid OTLP request count", pytrace=False)
    path, headers, data = receiver.packets[0]
    assert path == "/api/public/otel/v1/traces"
    for key, value in {
        "Authorization": "Bearer " + _PRIVATE["request_key"],
        "langfuse-project-id": "test-project",
        "Content-Type": "application/x-protobuf",
        "x-langfuse-ingestion-version": "4",
    }.items():
        if headers.get(key) != value:
            pytest.fail(f"invalid header: {key}", pytrace=False)
    check_private(data)
    [span] = decode_packet(data)
    assert span.name == "review.dlq"
    assert ("review_telemetry_export_failed" in caplog.text) == (status != 200)
    stdout, stderr = capsys.readouterr()
    check_private((caplog.text + stdout + stderr).encode())


@pytest.mark.parametrize("enabled", ["true", "invalid"])
async def test_invalid_export_configuration_falls_back_to_noop(monkeypatch, caplog, enabled):
    monkeypatch.setenv("AGENTICSEC_REVIEW_TELEMETRY_ENABLED", enabled)
    monkeypatch.setenv("AGENTICSEC_REVIEW_OTLP_ENDPOINT", "https://" + MARKER)
    async with _telemetry() as observer:
        assert isinstance(observer, NoOpProcessTelemetry)
    assert "review_telemetry_" in caplog.text and MARKER not in caplog.text


async def test_process_exits_within_shutdown_budget_when_exporter_hangs():
    program = dedent("""
        import asyncio
        from threading import Event
        from uuid import uuid4
        from opentelemetry.sdk.trace.export import SpanExporter
        from agenticsec.application.ports.project_review_telemetry import DeadLetterObservation
        from agenticsec.infrastructure.project_review.telemetry import otel

        class Blocked(SpanExporter):
            def export(self, spans):
                started.set()
                Event().wait()

        started = Event()
        async def main():
            observer = otel.OpenTelemetryReviewTelemetry(Blocked())
            with observer.dlq(review_id=uuid4(), dispatch_generation=1) as record:
                record(DeadLetterObservation(status="completed"))
            if not await asyncio.to_thread(started.wait, 5):
                raise RuntimeError("export_not_started")
            print("closing", flush=True)
            await observer.close()
        asyncio.run(main())
    """)
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        program,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        assert await asyncio.wait_for(process.stdout.readline(), 10) == b"closing\n"
        _, stderr = await asyncio.wait_for(process.communicate(), 4)
        assert process.returncode == 0
        if b"review_telemetry_shutdown_timeout" not in stderr:
            pytest.fail("missing shutdown timeout diagnostic", pytrace=False)
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()


def only_fields(message, allowed):
    for field, _ in message.ListFields():
        if field.name not in allowed:
            pytest.fail(f"unexpected OTLP field: {field.name}", pytrace=False)


# Independent wire contract. Token usage is confined to the generation schema.
_TIMING = {"review.status", "review.duration_ms", "review.dispatch_generation"}
_RESULT = {"review.outcome", "review.duration_seconds"}
_ROLE = {"review.role", "review.provider", "gen_ai.request.model"}
_WIRE_ATTRS = {
    "review.dispatch": _TIMING
    | {
        "review.outbox_wait_ms",
        "review.confirm_wait_ms",
        "review.publish_outcome",
        "review.settlement",
    },
    "review.delivery": _TIMING | {"review.publish_to_receive_ms", "review.disposition"},
    "review.attempt": _TIMING
    | {
        "review.attempt_count",
        "review.renewal",
        "review.completion",
        "review.failure",
        "review.retry",
    },
    "review.dlq": _TIMING | {"review.finalization"},
    "review.workflow": _RESULT
    | {
        "review.data_mode",
        "review.workflow_version",
        "review.processed_groups",
        "review.deferred_groups",
        "review.error_code",
    },
    "review.role": _RESULT
    | _ROLE
    | {"review.requests", "review.tool_calls", "review.prompt_version", "review.error_code"},
    "review.model_request": _RESULT
    | _ROLE
    | {"gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens", "review.error_code"},
    "review.tool": _RESULT | {"review.role", "review.tool"},
    "review.tool_validation": {"review.role", "review.tool", "review.outcome"},
    "review.output": _RESULT | {"review.stage"},
}
_OPTIONAL_ATTRS = {
    "review.outbox_wait_ms",
    "review.confirm_wait_ms",
    "review.publish_outcome",
    "review.settlement",
    "review.publish_to_receive_ms",
    "review.disposition",
    "review.renewal",
    "review.completion",
    "review.failure",
    "review.retry",
    "review.finalization",
    "review.requests",
    "review.tool_calls",
    "review.error_code",
    "gen_ai.usage.input_tokens",
    "gen_ai.usage.output_tokens",
}
_INTEGER_ATTRS = {
    "review.dispatch_generation",
    "review.outbox_wait_ms",
    "review.publish_to_receive_ms",
    "review.attempt_count",
    "review.workflow_version",
    "review.processed_groups",
    "review.deferred_groups",
    "review.requests",
    "review.tool_calls",
    "review.prompt_version",
    "gen_ai.usage.input_tokens",
    "gen_ai.usage.output_tokens",
}


def decode_packet(data):
    check_private(data)
    message = ExportTraceServiceRequest.FromString(data)
    original = message.SerializeToString()
    message.DiscardUnknownFields()
    if message.SerializeToString() != original:
        pytest.fail("unknown OTLP protobuf field", pytrace=False)
    spans = []
    for resource in message.resource_spans:
        only_fields(resource, {"resource", "scope_spans"})
        only_fields(resource.resource, {"attributes"})
        service = resource.resource.attributes
        if (
            len(service) != 1
            or service[0].key != "service.name"
            or service[0].value.string_value != "agenticsec-project-review"
        ):
            pytest.fail("invalid OTLP field: resource", pytrace=False)
        for group in resource.scope_spans:
            only_fields(group, {"scope", "spans"})
            only_fields(group.scope, {"name", "version"})
            if (group.scope.name, group.scope.version) != ("agenticsec.project_review", "1"):
                pytest.fail("invalid OTLP field: instrumentation_scope", pytrace=False)
            for span in group.spans:
                only_fields(
                    span,
                    {
                        "name",
                        "kind",
                        "trace_id",
                        "parent_span_id",
                        "span_id",
                        "start_time_unix_nano",
                        "end_time_unix_nano",
                        "attributes",
                        "status",
                        "flags",
                    },
                )
                only_fields(span.status, set())
                if span.name not in _WIRE_ATTRS:
                    pytest.fail("invalid OTLP field: span.name", pytrace=False)
                keys = set()
                for attr in span.attributes:
                    key = attr.key
                    if (
                        key not in _WIRE_ATTRS[span.name] | {"langfuse.observation.type"}
                        or key in keys
                    ):
                        pytest.fail(f"invalid OTLP attribute: {key}", pytrace=False)
                    keys.add(key)
                    kind = "string_value"
                    if key in _INTEGER_ATTRS:
                        kind = "int_value"
                    elif key in {
                        "review.duration_ms",
                        "review.duration_seconds",
                        "review.confirm_wait_ms",
                    }:
                        kind = "double_value"
                    if attr.value.WhichOneof("value") != kind:
                        pytest.fail(f"invalid OTLP attribute type: {key}", pytrace=False)
                required = (_WIRE_ATTRS[span.name] - _OPTIONAL_ATTRS) | {
                    "langfuse.observation.type"
                }
                for missing in required - keys:
                    pytest.fail(f"missing OTLP attribute: {missing}", pytrace=False)
                spans.append(span)
    return spans


class RecordingHTTPExporter(InMemorySpanExporter):
    """Both sinks see the same batch after the production allowlist."""

    def __init__(self, receiver):
        super().__init__()
        self.http = wire.LangfuseHTTPExporter(receiver.url, "test-project", _PRIVATE["request_key"])

    def export(self, spans):
        super().export(spans)
        return self.http.export(spans)


async def deliver_report(workflow, report, mode, telemetry):
    from agenticsec.application.ports.project_review import ReviewExecutionClaim, ReviewJobMessage
    from agenticsec.config import RabbitSettings
    from agenticsec.infrastructure.rabbitmq import project_review as amqp
    from tests.test_project_review_worker import worker

    message = ReviewJobMessage(schema_version=1, review_id=uuid4(), dispatch_generation=1)
    claim = ReviewExecutionClaim(
        message=message,
        lease_token=uuid4(),
        attempt_count=1,
        scan=report.scan,
        workflow_version=1,
        data_mode=mode,
    )
    store, reader, delivery = AsyncMock(), AsyncMock(), AsyncMock()
    store.claim.return_value = claim
    store.renew.return_value = "renewed"
    store.complete.return_value = "finished"
    store.fail.return_value = "failed"
    reader.get_report.return_value = report
    delivery.content_type = "application/json"
    delivery.body = message.model_dump_json().encode()
    delivery.message_id = amqp.message_id(message)
    delivery.redelivered = False
    delivery.headers = {}
    saved = []

    async def ack():
        if store.complete.await_count:
            saved.append(store.complete.await_args.args[-1])
        else:
            store.fail.assert_awaited_once()
            reason_code = store.fail.await_args.args[-1]
            check_private(reason_code.encode())

    delivery.ack.side_effect = ack
    instance = worker(
        (store, reader, workflow),
        telemetry=telemetry,
        timeout=timedelta(seconds=5),
        allowed_excerpt_projects=frozenset({report.scan.project_id}),
    )
    await amqp.consume_delivery(
        delivery,
        instance.handle,
        RabbitSettings(url="amqp://localhost/", _env_file=None),
        telemetry=telemetry,
    )
    delivery.ack.assert_awaited_once()
    delivery.reject.assert_not_called()
    return saved


@pytest.mark.parametrize(
    "scenario", ["metadata_only", "approved_excerpts", "invalid_arguments", "exception"]
)
async def test_real_agent_trace_and_otlp_privacy(receiver, monkeypatch, caplog, scenario):
    httpx2 = pytest.importorskip("httpx2", reason="requires project-review-llm")
    from project_review import models as m
    from project_review.application.workflow import ReviewWorkflow
    from project_review.infrastructure.agents import evidence
    from project_review.infrastructure.agents.providers import open_review_models
    from project_review.infrastructure.agents.recommendations import (
        PydanticAIRecommendationWriter,
    )
    from project_review.infrastructure.agents.settings import (
        ReviewModelSettings,
        RoleModelSettings,
    )

    from tests.test_project_review_api import REPORT
    from tests.test_project_review_pipeline_live import tool_reply

    monkeypatch.setenv("OPENROUTER_API_KEY", "synthetic-router")
    # Keep potential privacy-regression diagnostics out of pytest's captured-log report.
    monkeypatch.setattr(logging.getLogger(), "handlers", [caplog.handler])
    caplog.set_level(logging.DEBUG)
    mode = "metadata_only" if scenario == "metadata_only" else "approved_excerpts"
    verifier = RoleModelSettings(
        provider="openrouter",
        model_id="test/evidence",
        prompt_version=1,
        allowed_endpoints=("test-host",),
    )
    writer = verifier.model_copy(update={"model_id": "test/writer"})
    execution_id, result_id = uuid4(), uuid4()
    finding = m.ReviewFinding(
        ref=m.FindingRef(execution_id=execution_id, result_id=result_id, finding_id=uuid4()),
        rule_id="synthetic",
        context=m.FindingContext(origin="scanner_rule", description=_PRIVATE["finding_context"]),
        severity="low",
        location=m.FileLocation(path=_PRIVATE["path"], start_line=3),
    )
    execution = m.ReviewExecution(
        execution_id=execution_id,
        result_id=result_id,
        attempt_id=uuid4(),
        analyzer_key="code",
        target_id="a" * 64,
        target=m.SourceTreeTarget(),
        outcome="completed",
        coverage=m.Coverage(unit="file", expected=1, checked=1, skipped=0, failed=0),
        findings=(finding,),
    )
    report = REPORT.model_copy(update={"executions": (execution,)})
    requests = []
    executions = []
    get_finding = evidence._get_finding

    @wraps(get_finding)
    def count_finding(*args, **kwargs):
        executions.append("get_finding")
        return get_finding(*args, **kwargs)

    monkeypatch.setattr(evidence, "_get_finding", count_finding)

    class Reader:
        async def read_excerpt(self, scan, ref):
            executions.append("read_excerpt")
            if scenario == "exception":
                raise RuntimeError(f"{_PRIVATE['exception']} {_PRIVATE['finding_context']}")
            return m.SourceExcerpt(
                ref=ref, text=_PRIVATE["excerpt"] + " " + _PRIVATE["fingerprint"]
            )

    def respond(request):
        body = json.loads(request.content)
        model = body["model"]
        requests.append(model)
        if model == writer.model_id:
            assert _PRIVATE["finding_context"].encode() in request.content
            name = "submit_recommendation"
            args = {
                "priority": "low",
                "action": _PRIVATE["response"],
                "rationale": "synthetic",
                "finding_refs": ["f1"],
            }
        elif len(requests) == 1:
            if mode == "metadata_only":
                name, args = "get_finding", {"ref": "f1"}
            else:
                name, args = (
                    "read_excerpt",
                    {
                        "ref": "f1",
                        "start_line": _PRIVATE["arguments"]
                        if scenario == "invalid_arguments"
                        else 3,
                        "end_line": 3,
                    },
                )
        else:
            name = "submit_evidence_verdict"
            args = {"verdict": "supported", "finding_refs": ["f1"]}
            if mode == "metadata_only":
                assert _PRIVATE["finding_context"].encode() in request.content
                args["rationale"] = _PRIVATE["response"]
            else:
                if _PRIVATE["excerpt"].encode() not in request.content:
                    pytest.fail("missing excerpt in verifier input", pytrace=False)
                args.update(rationale_code="evidence_supports", excerpt_refs=["e1"])
        return tool_reply(len(requests), model, "test-host", name, args)

    sink = RecordingHTTPExporter(receiver)
    telemetry = OpenTelemetryReviewTelemetry(
        sink, models=frozenset({verifier.model_id, writer.model_id})
    )
    try:
        # A valid dispatch with one forbidden attribute must disappear at both sinks.
        with track(
            lambda: telemetry.dispatch(review_id=uuid4(), dispatch_generation=1, outbox_wait_ms=0),
            DispatchObservation(),
        ):
            trace.get_current_span().set_attribute("review.finding_ref", _PRIVATE["arguments"])
        async with open_review_models(
            ReviewModelSettings(evidence=verifier, recommendations=writer),
            transports={"openrouter": httpx2.MockTransport(respond)},
        ) as models:
            workflow = ReviewWorkflow(
                evidence.PydanticAIEvidenceVerifier(
                    models.evidence,
                    verifier,
                    excerpt_model=models.excerpt_evidence,
                    telemetry=telemetry,
                ),
                PydanticAIRecommendationWriter(models.recommendations, writer, telemetry=telemetry),
                1,
                Reader(),
                telemetry=telemetry,
            )
            saved = await deliver_report(workflow, report, mode, telemetry)
    finally:
        await telemetry.close()
    check_private(caplog.text.encode())
    success = scenario in {"metadata_only", "approved_excerpts"}
    assert len(saved) == int(success)
    if success:
        assert len(saved[0].recommendations) == 1
    spans = sink.get_finished_spans()
    in_memory = {s.context.span_id: s for s in spans}
    packets = [s for _, _, data in receiver.packets for s in decode_packet(data)]
    assert len(packets) == len(spans) == len(in_memory)
    assert len({s.context.trace_id for s in spans}) == 1
    for packet in packets:
        original = in_memory[int.from_bytes(packet.span_id)]
        if (
            packet.trace_id != original.context.trace_id.to_bytes(16)
            or packet.name != original.name
            or packet.parent_span_id
            != (original.parent.span_id.to_bytes(8) if original.parent else b"")
        ):
            pytest.fail("invalid OTLP span identity", pytrace=False)
        values = {a.key: getattr(a.value, a.value.WhichOneof("value")) for a in packet.attributes}
        if values != original.attributes:
            pytest.fail("invalid OTLP attribute projection", pytrace=False)

    parents = {
        "review.delivery": None,
        "review.attempt": "review.delivery",
        "review.workflow": "review.attempt",
        "review.role": "review.workflow",
        "review.model_request": "review.role",
        "review.output": "review.role",
        "review.tool": "review.role",
        "review.tool_validation": "review.role",
    }
    for span in spans:
        assert span.name in parents
        parent = in_memory[span.parent.span_id] if span.parent else None
        assert (parent.name if parent else None) == parents[span.name]
        assert span.attributes[wire.OBSERVATION_TYPE] == {
            "review.tool": "tool",
            "review.model_request": "generation",
        }.get(span.name, "span")
        if span.name != "review.model_request":
            assert not set(wire.TOKEN_KEYS.values()) & span.attributes.keys()
        if span.name in {"review.tool", "review.tool_validation"}:
            assert (
                parent.attributes["review.role"]
                == span.attributes["review.role"]
                == "evidence_verifier"
            )
        if span.name == "review.model_request":
            assert span.attributes[wire.MODEL] == parent.attributes[wire.MODEL]
            assert span.attributes["review.role"] == parent.attributes["review.role"]
    counts = Counter(s.name for s in spans)
    assert counts["review.delivery"] == counts["review.attempt"] == counts["review.workflow"] == 1
    assert counts["review.role"] == (2 if success else 1)
    assert counts["review.tool_validation"] == int(scenario == "invalid_arguments")
    assert [s.attributes["review.tool"] for s in spans if s.name == "review.tool"] == executions
    assert len(executions) == int(scenario != "invalid_arguments")
    for s in spans:
        if s.name == "review.tool_validation":
            assert s.attributes["review.outcome"] == "invalid_arguments"
        if s.name == "review.tool":
            assert s.attributes["review.outcome"] == ("error" if scenario == "exception" else "ok")
        if s.name == "review.workflow":
            assert s.attributes["review.data_mode"] == mode
    generations = [s for s in spans if s.name == "review.model_request"]
    assert [s.attributes[wire.MODEL] for s in generations] == requests
    for span in generations:
        assert span.attributes["gen_ai.usage.input_tokens"] == 128
        assert span.attributes["gen_ai.usage.output_tokens"] == 32
    if success:
        for role in [s for s in spans if s.name == "review.role"]:
            assert {
                s.attributes["review.stage"]
                for s in spans
                if s.name == "review.output" and s.parent.span_id == role.context.span_id
            } == {"validation", "processing"}


@pytest.mark.parametrize("response", [503, "hang"])
async def test_http_outage_during_review_preserves_durable_write_and_ack(
    receiver, monkeypatch, caplog, response
):
    from project_review.application.workflow import ReviewWorkflow

    from tests.test_project_review_api import REPORT

    configure_receiver(monkeypatch, receiver, "true")
    receiver.statuses.append(response)
    async with _telemetry() as telemetry:
        with track(
            lambda: telemetry.dispatch(review_id=uuid4(), dispatch_generation=1, outbox_wait_ms=0),
            DispatchObservation(),
        ):
            pass

        class Workflow:
            async def run(self, review):
                assert await asyncio.to_thread(receiver.received.wait, 4)
                return await ReviewWorkflow(AsyncMock(), AsyncMock(), 1, telemetry=telemetry).run(
                    review
                )

        saved = await deliver_report(Workflow(), REPORT, "metadata_only", telemetry)
        assert len(saved) == 1 and saved[0].coverage_summary.outcome == "partial"
        assert not receiver.release.is_set()
        closing_at = asyncio.get_running_loop().time()
    assert asyncio.get_running_loop().time() - closing_at < 3.5
    assert "review_telemetry_export_failed" in caplog.text
    check_private(caplog.text.encode())
