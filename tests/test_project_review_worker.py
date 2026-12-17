import asyncio
import json
from contextlib import asynccontextmanager, nullcontext
from datetime import timedelta
from io import BytesIO
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from project_review import models as review
from project_review.application.budget import (
    InMemoryReviewBudgetLedger,
    ReviewBudget,
    ReviewBudgetLimits,
    ReviewBudgetReservation,
)
from project_review.application.context_workflow import ContextReviewWorkflow
from project_review.application.errors import (
    PermanentRoleError,
    ReviewWorkflowError,
    TransientRoleError,
)
from project_review.application.ports import ReviewReportReader, ReviewReportUnavailableError
from project_review.models import ReviewInputV2

from agenticsec.application.ports.project_review import (
    OpenedReviewBudget,
    ReviewBudgetLeaseLostError,
    ReviewExecutionClaim,
    ReviewExecutionStore,
    ReviewJobMessage,
    ReviewRunner,
    ReviewStoreError,
)
from agenticsec.bootstrap import project_review as bootstrap
from agenticsec.bootstrap.project_review import run_sender
from agenticsec.config import (
    ProjectReviewSettings,
    RabbitSettings,
    Settings,
)
from agenticsec.infrastructure.rabbitmq import project_review as amqp
from agenticsec.project_inputs.local_reader import LocalSnapshotReader, project_snapshot_store
from agenticsec.services.project_access import ProjectUploadGrant
from agenticsec.services.project_review_worker import ProjectReviewWorker
from tests.fakes import DATABASE_DSN
from tests.project_review_telemetry import RecordingTelemetry
from tests.test_project_review_api import REPORT

TICK = timedelta(milliseconds=5)
DELAY = timedelta(seconds=1)


@pytest.fixture
def claim():
    return ReviewExecutionClaim(
        message=ReviewJobMessage(schema_version=1, review_id=uuid4(), dispatch_generation=2),
        lease_token=uuid4(),
        attempt_count=2,
        scan=REPORT.scan,
        workflow_version=2,
    )


def opened_budget(message, remaining=120):
    limits = ReviewBudgetLimits()
    return OpenedReviewBudget(
        InMemoryReviewBudgetLedger(message.review_id, limits), limits, remaining
    )


@pytest.fixture
def ports(claim):
    store = AsyncMock(spec=ReviewExecutionStore)
    reader = AsyncMock(spec=ReviewReportReader)
    runner = AsyncMock(spec=ReviewRunner)
    store.claim.return_value = claim
    store.open_budget.return_value = opened_budget(claim.message)
    store.complete.return_value = "finished"
    store.fail.return_value = "failed"
    store.schedule_retry.return_value = "retry_scheduled"
    store.renew.return_value = "renewed"
    reader.get_report.return_value = REPORT
    runner.run.side_effect = ContextReviewWorkflow(AsyncMock(), AsyncMock(), AsyncMock(), 1).run
    return store, reader, runner


def worker(ports, timeout=DELAY, **policy):
    return ProjectReviewWorker(
        *ports,
        renew_interval=TICK,
        execution_timeout=timeout,
        retry_delay=DELAY,
        busy_wait=TICK,
        busy_poll_interval=TICK,
        budget_limits=ReviewBudgetLimits(),
        allowed_projects=policy.pop("allowed_projects", frozenset({"demo"})),
        **policy,
    )


async def test_worker_reads_saved_scope_and_preserves_partial(claim, ports):
    store, reader, runner = ports
    assert await worker(ports).handle(claim.message) == "ack"
    reader.get_report.assert_awaited_once_with(
        claim.scan.run_id, frozenset({claim.scan.project_id})
    )
    store.open_budget.assert_awaited_once_with(
        claim.message, claim.lease_token, ReviewBudgetLimits()
    )
    budget = runner.run.await_args.kwargs["budget"]
    assert isinstance(budget, ReviewBudget) and 0 < budget.remaining_seconds <= 120
    runner.run.assert_awaited_once_with(
        ReviewInputV2(review_id=claim.message.review_id, report=REPORT), budget=budget
    )
    assert budget.limits is store.open_budget.return_value.limits
    message, token, result = store.complete.await_args.args
    assert (message, token, result.coverage_summary.outcome) == (
        claim.message,
        claim.lease_token,
        "partial",
    )


@pytest.mark.parametrize(
    "state,expected",
    [
        ("finished", "ack"),
        ("failed", "ack"),
        ("superseded", "ack"),
        ("invalid_delivery", "reject"),
        ("busy", "requeue"),
    ],
)
async def test_busy_rechecks_before_settlement(claim, ports, state, expected):
    store, reader, _ = ports
    store.claim.side_effect = ["busy", state]
    assert await worker(ports).handle(claim.message) == expected
    assert store.claim.await_count == 2
    reader.get_report.assert_not_called()


@pytest.mark.parametrize(
    "change,report,code",
    [
        ({}, None, "review_report_missing"),
        (
            {"scan": REPORT.scan.model_copy(update={"profile_version": 2})},
            REPORT,
            "review_scan_mismatch",
        ),
    ],
)
async def test_invalid_saved_request_fails_before_roles(claim, ports, change, report, code):
    store, reader, runner = ports
    store.claim.return_value = claim.model_copy(update=change)
    reader.get_report.return_value = report
    assert await worker(ports).handle(claim.message) == "ack"
    store.fail.assert_awaited_once_with(claim.message, claim.lease_token, code)
    runner.run.assert_not_called()


async def test_worker_rejects_v1_before_reading_report(claim, ports):
    store, reader, runner = ports
    store.claim.return_value = ReviewExecutionClaim.model_validate(
        claim.model_dump() | {"workflow_version": 1}
    )
    assert await worker(ports).handle(claim.message) == "ack"
    store.fail.assert_awaited_once_with(
        claim.message, claim.lease_token, "review_unsupported_workflow_version"
    )
    store.open_budget.assert_not_awaited()
    reader.get_report.assert_not_awaited()
    runner.run.assert_not_awaited()


async def test_foreign_project_is_denied_before_budget_and_report(claim, ports):
    store, reader, runner = ports
    assert await worker(ports, allowed_projects=frozenset({"other"})).handle(claim.message) == "ack"
    store.fail.assert_awaited_once_with(claim.message, claim.lease_token, "review_project_denied")
    store.open_budget.assert_not_awaited()
    reader.get_report.assert_not_awaited()
    runner.run.assert_not_awaited()


@pytest.mark.parametrize("stage", ["open", "reserve", "reconcile"])
async def test_budget_lease_loss_requeues_without_writing(claim, ports, stage):
    store, reader, runner = ports
    ledger = AsyncMock()
    if stage == "open":
        store.open_budget.side_effect = ReviewBudgetLeaseLostError()
    else:
        store.open_budget.return_value = OpenedReviewBudget(ledger, ReviewBudgetLimits(), 10)
        ledger.reserve.return_value = ReviewBudgetReservation(claim.message.review_id, 1, 10)
        getattr(ledger, stage).side_effect = ReviewBudgetLeaseLostError()

        async def run(review, *, budget):
            reservation = await budget.reserve(10)
            await budget.reconcile(reservation, 5)

        runner.run.side_effect = run
    assert await worker(ports).handle(claim.message) == "requeue"
    if stage == "open":
        reader.get_report.assert_not_awaited()
    store.complete.assert_not_called()
    store.fail.assert_not_called()
    store.schedule_retry.assert_not_called()


@pytest.mark.parametrize("remaining", [0, 0.02])
async def test_report_uses_remaining_budget_before_workflow(claim, ports, remaining):
    store, reader, runner = ports
    store.open_budget.return_value = opened_budget(claim.message, remaining)

    async def stall(*args):
        store.open_budget.assert_awaited_once()
        await asyncio.Event().wait()

    reader.get_report.side_effect = stall
    assert await worker(ports).handle(claim.message) == "ack"
    assert reader.get_report.await_count == int(remaining > 0)
    runner.run.assert_not_called()
    store.schedule_retry.assert_awaited_once_with(
        claim.message, claim.lease_token, "review_timeout", DELAY
    )


@pytest.mark.parametrize(
    "change",
    [
        {"project_id": "other"},
        {"run_id": uuid4()},
        {"snapshot_id": "f" * 64},
        {"profile_id": "other"},
        {"profile_version": 2},
    ],
)
async def test_authorized_review_requires_full_saved_scan_identity(claim, ports, change):
    store, reader, runner = ports
    reader.get_report.return_value = REPORT.model_copy(
        update={"scan": REPORT.scan.model_copy(update=change)}
    )
    who = frozenset({claim.scan.project_id})
    assert await worker(ports, allowed_projects=who).handle(claim.message) == "ack"
    store.fail.assert_awaited_once_with(claim.message, claim.lease_token, "review_scan_mismatch")
    runner.run.assert_not_awaited()


async def test_worker_requires_snapshot_root():
    pytest.importorskip("pydantic_ai")
    settings = Settings(
        database_dsn=DATABASE_DSN,
        project_review=ProjectReviewSettings(),
        snapshot_root=None,
        _env_file=None,
    )
    with pytest.raises(ValueError, match="review_snapshot_root_required"):
        await bootstrap.run_llm_worker(
            settings, RabbitSettings(url="amqp://localhost/", _env_file=None), asyncio.Event()
        )


@pytest.mark.parametrize("authorized", [True, False])
async def test_worker_bootstrap_scopes_both_roles_to_snapshot_projects(
    claim, ports, monkeypatch, tmp_path, authorized
):
    models = pytest.importorskip(
        "pydantic_ai.models.function", reason="requires project-review-llm"
    )
    messages = pytest.importorskip("pydantic_ai.messages", reason="requires project-review-llm")
    from project_review.infrastructure.agents import providers

    text = "synthetic-project-excerpt"
    project = claim.scan.project_id
    snapshot_id = project_snapshot_store(tmp_path, project).build(
        project, [("src/main.py", BytesIO(text.encode("utf-8")))]
    )
    saved = claim.model_copy(
        update={
            "scan": claim.scan.model_copy(
                update={
                    "snapshot_id": snapshot_id,
                    "profile_id": "project-pilot",
                }
            ),
        }
    )
    result_id, execution_id = uuid4(), uuid4()
    finding = review.ReviewFinding(
        ref=review.FindingRef(execution_id=execution_id, result_id=result_id, finding_id=uuid4()),
        rule_id="synthetic",
        severity="low",
        location=review.FileLocation(path="src/main.py", start_line=1),
    )
    execution = review.ReviewExecution(
        execution_id=execution_id,
        result_id=result_id,
        attempt_id=uuid4(),
        analyzer_key="code",
        target_id="a" * 64,
        target=review.SourceTreeTarget(),
        outcome="completed",
        coverage=review.Coverage(unit="file", expected=1, checked=1, skipped=0, failed=0),
        findings=(finding,),
    )
    store, reader, _ = ports
    store.claim.return_value = saved
    reader.get_report.return_value = REPORT.model_copy(
        update={"scan": saved.scan, "executions": (execution,)}
    )
    settings = Settings(
        database_dsn=DATABASE_DSN,
        project_review=ProjectReviewSettings(),
        snapshot_upload_grants=(
            ProjectUploadGrant(
                project_id=project if authorized else "other", token_sha256="1" * 64
            ),
        ),
        snapshot_root=tmp_path,
        _env_file=None,
    )
    role = {
        "provider": "openrouter",
        "model_id": "vendor/evidence",
        "allowed_endpoints": ["host"],
        "prompt_version": 3,
    }
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("OPENROUTER_API_KEY", "synthetic-router")
    monkeypatch.setenv(
        "AGENTICSEC_PROJECT_REVIEW_WORKER",
        json.dumps({"models": {"evidence": role, "recommendations": role | {"prompt_version": 2}}}),
    )

    opened = []
    original_open = LocalSnapshotReader.open

    async def open_snapshot(self, project_id, digest):
        opened.append((project_id, digest))
        return await original_open(self, project_id, digest)

    calls = []

    async def respond(history, info):
        assert not info.function_tools
        assert text in repr(history)
        name = info.output_tools[0].name
        calls.append(name)
        if name == "submit_evidence_verdict":
            output = {
                "assessments": [
                    {"ref": "f1", "verdict": "supported", "rationale": "Да", "excerpt_id": "e1"}
                ]
            }
        else:
            output = {
                "recommendations": [
                    {
                        "action": "Проверить",
                        "priority": "high",
                        "rationale": "Причина",
                        "finding_refs": ["f1"],
                        "excerpt_ids": ["e1"],
                    }
                ]
            }
        return messages.ModelResponse(parts=[messages.ToolCallPart(name, output)])

    @asynccontextmanager
    async def open_models(config, *, api_keys):
        model = models.FunctionModel(respond)
        yield SimpleNamespace(evidence=model, recommendations=model)

    async def consume(connection, rabbit, instance, **kwargs):
        assert await instance.handle(saved.message) == "ack"

    monkeypatch.setattr(LocalSnapshotReader, "open", open_snapshot)
    monkeypatch.setattr(providers, "open_review_models", open_models)
    monkeypatch.setattr(bootstrap, "_database", lambda settings: nullcontext(None))
    monkeypatch.setattr(bootstrap, "_broker", lambda *args: nullcontext(None))
    monkeypatch.setattr(bootstrap, "_store", lambda *args: store)
    monkeypatch.setattr(bootstrap, "ProjectScanReportReader", lambda queries: reader)
    monkeypatch.setattr(bootstrap, "consume_worker", consume)
    await bootstrap.run_llm_worker(
        settings,
        RabbitSettings(url="amqp://guest:guest@localhost/", _env_file=None),
        asyncio.Event(),
    )
    if not authorized:
        store.fail.assert_awaited_once_with(
            saved.message, saved.lease_token, "review_project_denied"
        )
        reader.get_report.assert_not_awaited()
        assert calls == opened == []
    else:
        store.open_budget.assert_awaited_once_with(
            saved.message, saved.lease_token, ReviewBudgetLimits()
        )
        store.complete.assert_awaited_once()
        result = store.complete.await_args.args[-1]
        assert [p.prompt_version for p in result.role_provenance] == [3, 2]
        assert calls == ["submit_evidence_verdict", "submit_recommendation"]
        assert opened == [(project, snapshot_id)]
        assert store.open_budget.return_value.ledger.requests_used == 2
        assert text not in result.model_dump_json()


@pytest.mark.parametrize(
    "error,code",
    [
        (PermanentRoleError(), "review_role_failed"),
        (ReviewWorkflowError("invalid_evidence_verdict"), "invalid_evidence_verdict"),
        (RuntimeError("synthetic"), "review_execution_failed"),
    ],
)
async def test_role_failures_use_safe_codes(claim, ports, error, code):
    store, _, runner = ports
    runner.run.side_effect = error
    assert await worker(ports).handle(claim.message) == "ack"
    store.fail.assert_awaited_once_with(claim.message, claim.lease_token, code)


@pytest.mark.parametrize(
    "source,code,delay",
    [
        ("role", "review_role_unavailable", timedelta(minutes=5)),
        ("reader", "review_report_unavailable", DELAY),
        ("pending", "review_report_unavailable", DELAY),
        ("timeout", "review_timeout", DELAY),
    ],
)
async def test_transient_errors_schedule_bounded_retry(claim, ports, source, code, delay):
    store, reader, runner = ports

    async def stall(*args):
        await asyncio.Event().wait()

    if source == "role":
        runner.run.side_effect = TransientRoleError(timedelta(days=1))
    elif source == "reader":
        reader.get_report.side_effect = ReviewReportUnavailableError()
    elif source == "pending":
        reader.get_report.return_value = "not_ready"
    else:
        reader.get_report.side_effect = stall
    telemetry = RecordingTelemetry()
    assert await worker(ports, timeout=TICK * 4, telemetry=telemetry).handle(claim.message) == "ack"
    [(_, _, span)] = telemetry.observations
    assert span.retry == "retry_scheduled" and span.failure is None
    store.schedule_retry.assert_awaited_once_with(claim.message, claim.lease_token, code, delay)


@pytest.mark.parametrize("method", ["claim", "complete", "fail", "schedule_retry"])
async def test_storage_errors_leave_delivery_available(claim, ports, method):
    store, _, runner = ports
    if method == "fail":
        store.complete.return_value = "invalid_result"
    if method == "schedule_retry":
        runner.run.side_effect = TransientRoleError()
    getattr(store, method).side_effect = ReviewStoreError()
    assert await worker(ports).handle(claim.message) == "requeue"


@pytest.mark.parametrize("loss", ["lease_lost", ReviewStoreError(), "cancel"])
async def test_renewal_loss_or_shutdown_cancels_work_without_writes(claim, ports, loss):
    store, _, runner = ports
    started, ended = asyncio.Event(), asyncio.Event()

    async def stall(review, *, budget):
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            ended.set()

    runner.run.side_effect = stall
    store.renew.side_effect = ["renewed", loss]
    telemetry = RecordingTelemetry()
    task = asyncio.create_task(worker(ports, telemetry=telemetry).handle(claim.message))
    await started.wait()
    if loss == "cancel":
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    else:
        assert await task == "requeue"
        assert store.renew.await_count == 2
    [(name, fields, span)] = telemetry.observations
    assert name == "attempt" and fields["attempt_count"] == claim.attempt_count
    if loss == "cancel":
        assert span.status == "cancelled"
    elif loss == "lease_lost":
        assert span.renewal == "lease_lost"
    else:
        assert span.status == "error"
    assert ended.is_set()
    store.complete.assert_not_called()
    store.fail.assert_not_called()
    store.schedule_retry.assert_not_called()


@pytest.mark.parametrize("shutdown", [True, False])
async def test_dlq_holds_delivery_through_outage_until_commit_or_stop(claim, ports, shutdown):
    store, _, _ = ports
    stop = asyncio.Event()
    packet = AsyncMock()
    packet.body = claim.message.model_dump_json().encode()
    packet.content_type = "application/json"
    packet.message_id = amqp.message_id(claim.message)
    settings = RabbitSettings(url="amqp://localhost/", requeue_delay=0.001, _env_file=None)
    connection = MagicMock()
    channel = connection.channel.return_value.__aenter__.return_value
    queue = MagicMock()
    channel.get_queue = AsyncMock(return_value=queue)
    deliveries = queue.iterator.return_value.__aenter__.return_value
    deliveries.__aiter__.return_value = [packet]

    async def finalize(message):
        assert message == claim.message
        packet.ack.assert_not_called()
        if store.finalize_dead_letter.await_count == 1:
            if shutdown:
                stop.set()
            raise ReviewStoreError()
        return "busy" if store.finalize_dead_letter.await_count == 2 else "failed"

    store.finalize_dead_letter.side_effect = finalize
    telemetry = RecordingTelemetry()
    await amqp.consume_dead_letters(connection, settings, store, stop=stop, telemetry=telemetry)
    results = [(s.status, s.finalization) for name, _, s in telemetry.observations if name == "dlq"]
    assert results == (
        [("error", None)]
        if shutdown
        else [("error", None), ("completed", "busy"), ("completed", "failed")]
    )
    channel.get_queue.assert_awaited_once_with("project.review.dlq")
    queue.iterator.assert_called_once_with(no_ack=False)
    assert packet.ack.await_count == (0 if shutdown else 1)
    packet.reject.assert_not_called()


async def test_sender_requires_time_for_confirmation_and_settlement():
    settings = Settings(
        database_dsn=DATABASE_DSN,
        database_command_timeout_seconds=5,
        project_review=ProjectReviewSettings(outbox_lease_seconds=10),
        _env_file=None,
    )
    rabbit = RabbitSettings(url="amqp://localhost/", confirm_timeout=5, _env_file=None)
    with pytest.raises(ValueError, match="review_outbox_lease_too_short"):
        await run_sender(settings, rabbit, asyncio.Event())


async def test_attempt_context_reaches_work_and_partial_write_before_ack(claim, ports):
    store, _, runner = ports
    telemetry = RecordingTelemetry()
    packet = AsyncMock()
    packet.body = claim.message.model_dump_json().encode()
    packet.content_type = "application/json"
    packet.message_id = amqp.message_id(claim.message)
    packet.redelivered = False
    packet.headers = {}
    saved = claim.model_copy(update={"attempt_count": 5})
    store.claim.side_effect = [saved, "finished"]
    writes = []
    workflow = runner.run.side_effect

    async def run(review, *, budget):
        assert telemetry.active.get() == ("delivery", "attempt")
        result = await workflow(review, budget=budget)
        return result.model_copy(update={"outcome": "partial", "over_budget_groups": ("deferred",)})

    async def complete(message, lease_token, result):
        assert result.outcome == "partial"
        assert message == saved.message and lease_token == saved.lease_token
        assert telemetry.active.get() == ("delivery", "attempt")
        writes.append("complete")
        return "finished"

    async def ack():
        assert telemetry.active.get() == ("delivery",)
        writes.append("ack")

    runner.run.side_effect = run
    store.complete.side_effect = complete
    packet.ack.side_effect = ack
    instance = worker(ports, telemetry=telemetry)
    settings = RabbitSettings(url="amqp://localhost/", _env_file=None)
    for _ in range(2):
        await amqp.consume_delivery(packet, instance.handle, settings, telemetry=telemetry)
    assert writes == ["complete", "ack", "ack"]
    store.open_budget.assert_awaited_once()
    assert [name for name, _, _ in telemetry.observations] == ["attempt", "delivery", "delivery"]
    _, fields, result = telemetry.observations[0]
    assert fields == dict(review_id=claim.message.review_id, dispatch_generation=2, attempt_count=5)
    assert result.completion == "finished"
    assert telemetry.active.get() == ()


async def test_otlp_outage_preserves_durable_result_and_ack(claim, ports, caplog):
    pytest.importorskip("opentelemetry.sdk.trace", reason="requires project-review-telemetry")
    from opentelemetry.sdk.trace.export import SpanExporter

    from agenticsec.application.ports.project_review_telemetry import DispatchObservation
    from agenticsec.infrastructure.project_review.telemetry.otel import OpenTelemetryReviewTelemetry

    loop = asyncio.get_running_loop()
    export_attempted = asyncio.Event()
    batches = []

    class Unavailable(SpanExporter):
        def export(self, spans):
            batches.append({span.name for span in spans})
            loop.call_soon_threadsafe(export_attempted.set)
            raise OSError("private-export-failure")

    telemetry = OpenTelemetryReviewTelemetry(Unavailable())
    store, _, runner = ports
    workflow = ContextReviewWorkflow(AsyncMock(), AsyncMock(), AsyncMock(), 1, telemetry=telemetry)
    lease_renewed = asyncio.Event()

    async def renew(message, lease_token):
        lease_renewed.set()
        return "renewed"

    store.renew.side_effect = renew

    async def run(review, *, budget):
        await asyncio.wait_for(asyncio.gather(export_attempted.wait(), lease_renewed.wait()), 4)
        return await workflow.run(review, budget=budget)

    runner.run.side_effect = run
    packet = AsyncMock()
    packet.content_type = "application/json"
    packet.body = claim.message.model_dump_json().encode()
    packet.message_id = amqp.message_id(claim.message)
    packet.redelivered = False
    packet.headers = {}

    async def ack():
        store.complete.assert_awaited_once()
        result = store.complete.await_args.args[-1]
        assert (
            result.review_id == claim.message.review_id
            and result.coverage_summary.outcome == "partial"
        )

    packet.ack.side_effect = ack
    settings = RabbitSettings(url="amqp://localhost/", _env_file=None)
    with telemetry.dispatch(
        review_id=claim.message.review_id, dispatch_generation=2, outbox_wait_ms=0
    ) as record:
        record(DispatchObservation(status="completed", publish_outcome="confirmed"))
    try:
        await amqp.consume_delivery(
            packet,
            worker(ports, timeout=timedelta(seconds=5), telemetry=telemetry).handle,
            settings,
            telemetry=telemetry,
        )
    finally:
        await telemetry.close()
    packet.ack.assert_awaited_once()
    assert store.renew.await_count > 0
    assert set.union(*batches) == {
        "review.dispatch",
        "review.attempt",
        "review.delivery",
        "review.workflow",
    }
    assert "review_telemetry_export_failed" in caplog.text
    assert "private-export-failure" not in caplog.text
