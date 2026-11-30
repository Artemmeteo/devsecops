import asyncio
from dataclasses import dataclass
from datetime import timedelta
from hashlib import sha256
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from agenticsec.application.ports.project_execution import ClaimedExecution, ExecutionStore
from agenticsec.application.ports.project_scan import (
    Analyzer,
    SnapshotReader,
    TransientAnalysisError,
    VerifiedSnapshot,
)
from agenticsec.config import Settings
from agenticsec.project_inputs.models import BlobRef, Manifest, SourceFileRef
from agenticsec.project_runs.foundation_profile import FOUNDATION_SMOKE
from agenticsec.project_runs.jobs import WorkerPool
from agenticsec.project_runs.outbox import ProjectJobMessage
from agenticsec.project_runs.planning import plan_run
from agenticsec.project_runs.port import RunStoreError
from agenticsec.project_runs.results import Coverage, failed_result
from agenticsec.project_runs.targets import SourceTreeTarget, target_id
from agenticsec.services.project_worker import ProjectWorker
from agenticsec.tools.foundation_scan import FoundationCodeAnalyzer, FoundationConfigAnalyzer
from tests.fakes import DATABASE_DSN


def test_smoke_profile_requires_explicit_dev_setting(monkeypatch):
    monkeypatch.setenv("AGENTICSEC_DATABASE_DSN", DATABASE_DSN)
    assert Settings().project_run_profiles == ()
    monkeypatch.setenv("AGENTICSEC_FOUNDATION_SMOKE_ENABLED", "true")
    (profile,) = Settings().project_run_profiles
    assert (profile.profile_id, profile.profile_version) == ("foundation-smoke", 1)
    assert [step.worker_pool for step in profile.steps] == [WorkerPool.code, WorkerPool.config]
    monkeypatch.setenv("AGENTICSEC_ENVIRONMENT", "production")
    assert Settings().project_run_profiles == ()


@pytest.fixture
def snapshot():
    contents = {
        "src/main.py": b"pass",
        "src/settings.yml": b"enabled: true",
        "src/nested/test.PY": b"# sample",
        "src/readme.md": b"# Docs",
        "src2/other.py": b"# outside",
        "src2/other.yml": b"outside: true",
    }
    files, blobs = [], {}
    for path, data in contents.items():
        blob = BlobRef(sha256=sha256(data).hexdigest(), size=len(data))
        files.append(SourceFileRef(path=path, blob=blob))
        blobs[blob] = data
    verified = AsyncMock(spec=VerifiedSnapshot)
    verified.manifest = Manifest(project_id="demo", files=tuple(files))
    verified.read_blob.side_effect = blobs.__getitem__
    return verified


@dataclass
class Scenario:
    store: AsyncMock
    reader: AsyncMock
    analyzer: AsyncMock
    claim: ClaimedExecution
    message: ProjectJobMessage
    worker: ProjectWorker


@pytest.fixture
def scenario(snapshot):
    job = plan_run("demo", uuid4(), snapshot.manifest, FOUNDATION_SMOKE).jobs[0]
    claim = ClaimedExecution(job=job, attempt_id=uuid4(), result_id=uuid4(), lease_token=uuid4())
    store = AsyncMock(spec=ExecutionStore)
    store.claim.return_value = claim
    store.renew.return_value = "renewed"
    store.complete.return_value = "finished"
    store.schedule_retry.return_value = "retry_scheduled"
    reader, analyzer = AsyncMock(spec=SnapshotReader), AsyncMock(spec=Analyzer)
    reader.open.return_value = snapshot
    analyzer.analyze.side_effect = FoundationCodeAnalyzer().analyze
    worker = ProjectWorker(
        store,
        reader,
        {job.analyzer_key: analyzer},
        job.worker_pool,
        renew_interval=timedelta(milliseconds=5),
        retry_delay=timedelta(seconds=2),
        busy_wait=timedelta(milliseconds=15),
        busy_poll_interval=timedelta(milliseconds=1),
    )
    message = ProjectJobMessage(execution_id=job.execution_id, dispatch_generation=1)
    return Scenario(store, reader, analyzer, claim, message, worker)


async def test_worker_reads_claimed_snapshot_and_commits_reserved_result(scenario, snapshot):
    s = scenario
    job = s.claim.job
    assert await s.worker.handle(s.message) == "ack"
    s.store.claim.assert_awaited_once_with(job.execution_id, 1, WorkerPool.code)
    s.reader.open.assert_awaited_once_with(job.project_id, job.snapshot_id)
    s.analyzer.analyze.assert_awaited_once_with(
        job, snapshot, attempt_id=s.claim.attempt_id, result_id=s.claim.result_id
    )
    eid, token, result = s.store.complete.await_args.args
    assert (eid, token, result.result_id) == (
        job.execution_id,
        s.claim.lease_token,
        s.claim.result_id,
    )
    assert result.outcome == "completed" and result.coverage.checked == 3


@pytest.mark.parametrize(
    "index,adapter,paths",
    [
        (0, FoundationCodeAnalyzer(), ["src/main.py", "src/nested/test.PY"]),
        (1, FoundationConfigAnalyzer(), ["src/settings.yml"]),
    ],
)
async def test_smoke_adapters_read_only_selected_files_and_report_their_version(
    snapshot, index, adapter, paths
):
    job = plan_run("demo", uuid4(), snapshot.manifest, FOUNDATION_SMOKE).jobs[index]
    target = SourceTreeTarget(root="src")
    job = job.model_copy(update={"target": target, "target_id": target_id(target)})
    ids = {"attempt_id": uuid4(), "result_id": uuid4()}
    result = await adapter.analyze(job, snapshot, **ids)
    selected = [item.blob for item in snapshot.manifest.files if item.path in paths]
    assert [call.args[0] for call in snapshot.read_blob.await_args_list] == selected
    assert result.coverage == Coverage(
        unit="file", expected=len(paths), checked=len(paths), skipped=0, failed=0
    )
    (tool,) = result.provenance
    assert (tool.name, tool.kind, tool.version) == (job.analyzer_key, "tool", "1")
    assert result == await adapter.analyze(job, snapshot, **ids)
    absent = SourceTreeTarget(root="absent")
    skipped = await adapter.analyze(
        job.model_copy(update={"target": absent, "target_id": target_id(absent)}), snapshot, **ids
    )
    assert (skipped.outcome, skipped.reason_code, skipped.coverage.checked) == (
        "skipped",
        "no_matching_files",
        0,
    )


@pytest.mark.parametrize("status", ["retry_scheduled", "finished", "lease_lost"])
async def test_transient_failure_retries_via_outbox_before_ack(scenario, status):
    s = scenario
    s.analyzer.analyze.side_effect = TransientAnalysisError("private")
    s.store.schedule_retry.return_value = status
    assert await s.worker.handle(s.message) == ("requeue" if status == "lease_lost" else "ack")
    s.store.schedule_retry.assert_awaited_once_with(
        s.message.execution_id, s.claim.lease_token, "analysis_unavailable", timedelta(seconds=2)
    )
    s.store.complete.assert_not_called()


async def test_job_timeout_cancels_open_and_schedules_retry(scenario):
    s = scenario
    job = s.claim.job.model_copy(update={"timeout_seconds": 1})
    s.store.claim.return_value = s.claim.model_copy(update={"job": job})
    cancelled = asyncio.Event()

    async def stalled_open(*args):
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.set()

    s.reader.open.side_effect = stalled_open
    async with asyncio.timeout(3):
        assert await s.worker.handle(s.message) == "ack"
    assert cancelled.is_set()
    s.analyzer.analyze.assert_not_called()
    assert s.store.renew.await_count >= 1
    assert s.store.schedule_retry.await_args.args[2] == "analysis_timeout"


@pytest.mark.parametrize("error", ["input", "foreign_result", "contract", "unknown_analyzer"])
async def test_permanent_failure_saves_safe_result(scenario, error):
    s = scenario
    if error == "input":
        s.reader.open.side_effect = ValueError("private")
    elif error == "unknown_analyzer":
        job = s.claim.job.model_copy(update={"analyzer_key": "absent"})
        s.store.claim.return_value = s.claim.model_copy(update={"job": job})
    else:
        s.analyzer.analyze.side_effect = None
        s.analyzer.analyze.return_value = (
            failed_result(s.claim.job, uuid4(), uuid4(), "bad")
            if error == "foreign_result"
            else {"result": "private"}
        )
    assert await s.worker.handle(s.message) == "ack"
    failure = s.store.complete.await_args.args[-1]
    assert failure.outcome == "failed" and failure.result_id == s.claim.result_id
    assert failure.reason_code == {
        "input": "invalid_analysis_input",
        "unknown_analyzer": "unknown_analyzer",
    }.get(error, "invalid_analyzer_result")
    assert "private" not in failure.model_dump_json()
    s.store.schedule_retry.assert_not_called()


@pytest.mark.parametrize(
    "operation", ["claim", "complete", "schedule_retry", "finalize_dead_letter"]
)
async def test_state_write_or_read_failure_keeps_delivery(scenario, operation):
    s = scenario
    getattr(s.store, operation).side_effect = RunStoreError("db_unavailable")
    if operation == "schedule_retry":
        s.analyzer.analyze.side_effect = TransientAnalysisError()
    handler = (
        s.worker.handle_dead_letter if operation == "finalize_dead_letter" else s.worker.handle
    )
    assert await handler(s.message) == "requeue"
    if operation == "complete":
        s.store.schedule_retry.assert_not_called()


@pytest.mark.parametrize("lost", ["lease_lost", RunStoreError("db_unavailable")])
async def test_failed_renewal_stops_analysis_without_writing(scenario, lost):
    s = scenario
    stopped = asyncio.Event()

    async def blocked(*args, **kwargs):
        try:
            await asyncio.Event().wait()
        finally:
            stopped.set()

    s.analyzer.analyze.side_effect = blocked
    s.store.renew.side_effect = [lost]
    async with asyncio.timeout(1):
        assert await s.worker.handle(s.message) == "requeue"
    assert stopped.is_set()
    s.store.complete.assert_not_called()
    s.store.schedule_retry.assert_not_called()


async def test_worker_cancellation_drains_work_and_leaves_lease_for_redelivery(scenario):
    s = scenario
    started, stopped = asyncio.Event(), asyncio.Event()

    async def blocked(*args, **kwargs):
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            stopped.set()

    s.analyzer.analyze.side_effect = blocked
    task = asyncio.create_task(s.worker.handle(s.message))
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert stopped.is_set()
    s.store.complete.assert_not_called()
    s.store.schedule_retry.assert_not_called()


@pytest.mark.parametrize(
    "method,operation", [("handle", "claim"), ("handle_dead_letter", "finalize_dead_letter")]
)
@pytest.mark.parametrize(
    "outcome,action",
    [
        ("finished", "ack"),
        ("superseded", "ack"),
        ("invalid_delivery", "reject"),
        ("busy", "requeue"),
    ],
)
async def test_busy_delivery_waits_and_rechecks_store_with_bounded_wait(
    scenario, method, operation, outcome, action
):
    s = scenario
    check = getattr(s.store, operation)
    if outcome == "busy":
        check.return_value = outcome
    else:
        check.side_effect = ["busy", outcome]
    async with asyncio.timeout(1):
        assert await getattr(s.worker, method)(s.message) == action
    assert check.await_count >= 2
    check.assert_awaited_with(
        s.message.execution_id, s.message.dispatch_generation, WorkerPool.code
    )
    s.reader.open.assert_not_called()
    s.analyzer.analyze.assert_not_called()


async def test_renewal_allows_slow_analysis_to_complete_with_reserved_ids(scenario):
    s = scenario
    renewed = asyncio.Event()

    async def renew(eid, token):
        assert (eid, token) == (s.claim.job.execution_id, s.claim.lease_token)
        renewed.set()
        return "renewed"

    async def slow_analysis(*args, **kwargs):
        await renewed.wait()
        return await FoundationCodeAnalyzer().analyze(*args, **kwargs)

    s.analyzer.analyze.side_effect = slow_analysis
    s.store.renew.side_effect = renew
    async with asyncio.timeout(1):
        assert await s.worker.handle(s.message) == "ack"
    s.store.renew.assert_awaited()
    result = s.store.complete.await_args.args[-1]
    assert (result.result_id, result.attempt_id, result.outcome) == (
        s.claim.result_id,
        s.claim.attempt_id,
        "completed",
    )


async def test_lease_lost_at_completion_leaves_delivery_for_recheck(scenario):
    s = scenario
    s.store.complete.return_value = "lease_lost"
    assert await s.worker.handle(s.message) == "requeue"
    s.store.complete.assert_awaited_once()
    s.store.schedule_retry.assert_not_called()


async def test_store_contract_rejection_is_finalized_before_ack(scenario):
    s = scenario
    s.store.complete.side_effect = ["invalid_result", "finished"]
    assert await s.worker.handle(s.message) == "ack"
    result = s.store.complete.await_args.args[-1]
    assert (result.outcome, result.reason_code, result.result_id) == (
        "failed",
        "invalid_analyzer_result",
        s.claim.result_id,
    )


async def test_replayed_dlq_checks_durable_state_each_time(scenario):
    s = scenario
    s.store.finalize_dead_letter.return_value = "finished"
    assert await s.worker.handle_dead_letter(s.message) == "ack"
    assert await s.worker.handle_dead_letter(s.message) == "ack"
    assert s.store.finalize_dead_letter.await_count == 2
    s.store.claim.assert_not_called()
    s.store.complete.assert_not_called()
