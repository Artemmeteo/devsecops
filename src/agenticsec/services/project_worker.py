import asyncio
from collections.abc import Awaitable, Callable, Mapping
from datetime import timedelta
from typing import Literal
from uuid import UUID

from agenticsec.application.ports.project_execution import (
    ClaimedExecution,
    DeliveryOutcome,
    ExecutionStore,
)
from agenticsec.application.ports.project_scan import (
    Analyzer,
    SnapshotReader,
    TransientAnalysisError,
)
from agenticsec.project_runs.jobs import WorkerPool
from agenticsec.project_runs.models import AnalyzerKey
from agenticsec.project_runs.outbox import ProjectJobMessage
from agenticsec.project_runs.port import RunStoreError
from agenticsec.project_runs.results import AnalyzerResult, failed_result, matches_job

type DeliveryDisposition = Literal["ack", "requeue", "reject"]
type _RetryReason = Literal["analysis_timeout", "analysis_unavailable", "analyzer_error"]


def _disposition(outcome: DeliveryOutcome) -> DeliveryDisposition:
    if outcome in ("finished", "superseded"):
        return "ack"
    if outcome == "invalid_delivery":
        return "reject"
    return "requeue"


class ProjectDeadLetterHandler:
    def __init__(
        self,
        store: ExecutionStore,
        worker_pool: WorkerPool,
        *,
        busy_wait: timedelta = timedelta(seconds=1),
        busy_poll_interval: timedelta = timedelta(milliseconds=200),
    ) -> None:
        if busy_wait < timedelta(0) or busy_poll_interval <= timedelta(0):
            raise ValueError("invalid_worker_interval")
        self._store = store
        self._pool = worker_pool
        self._busy_wait = busy_wait.total_seconds()
        self._busy_poll = busy_poll_interval.total_seconds()

    async def _wait_for_delivery[T](
        self, message: ProjectJobMessage, operation: Callable[[UUID, int, WorkerPool], Awaitable[T]]
    ) -> T:
        loop = asyncio.get_running_loop()
        until = loop.time() + self._busy_wait
        while True:
            outcome = await operation(message.execution_id, message.dispatch_generation, self._pool)
            remaining = until - loop.time()
            if outcome != "busy" or remaining <= 0:
                return outcome
            await asyncio.sleep(min(self._busy_poll, remaining))

    async def handle_dead_letter(self, message: ProjectJobMessage) -> DeliveryDisposition:
        try:
            outcome = await self._wait_for_delivery(message, self._store.finalize_dead_letter)
        except RunStoreError, OSError:
            return "requeue"
        return _disposition(outcome)


class ProjectWorker(ProjectDeadLetterHandler):
    """ACK permits confirmation, requeue retains the delivery, and reject flags invalid routing."""

    def __init__(
        self,
        store: ExecutionStore,
        snapshots: SnapshotReader,
        analyzers: Mapping[AnalyzerKey, Analyzer],
        worker_pool: WorkerPool,
        *,
        renew_interval: timedelta,
        retry_delay: timedelta,
        busy_wait: timedelta = timedelta(seconds=1),
        busy_poll_interval: timedelta = timedelta(milliseconds=200),
    ) -> None:
        super().__init__(
            store, worker_pool, busy_wait=busy_wait, busy_poll_interval=busy_poll_interval
        )
        if renew_interval <= timedelta(0) or retry_delay < timedelta(0):
            raise ValueError("invalid_worker_interval")
        self._snapshots = snapshots
        self._analyzers = dict(analyzers)
        self._renew_interval = renew_interval.total_seconds()
        self._retry_delay = retry_delay

    async def handle(self, message: ProjectJobMessage) -> DeliveryDisposition:
        try:
            claim = await self._wait_for_delivery(message, self._store.claim)
            if not isinstance(claim, ClaimedExecution):
                return _disposition(claim)
            if (
                claim.job.execution_id != message.execution_id
                or claim.job.worker_pool != self._pool
            ):
                return "requeue"
            return await self._run_claim(claim)
        except RunStoreError, OSError:
            # A state write can have committed even if its response was lost.
            return "requeue"

    async def _run_claim(self, claim: ClaimedExecution) -> DeliveryDisposition:
        job = claim.job
        work = asyncio.create_task(self._analyze(claim))
        try:
            while not work.done():
                done, _ = await asyncio.wait((work,), timeout=self._renew_interval)
                if not done:
                    renewal = await self._store.renew(job.execution_id, claim.lease_token)
                    if renewal == "lease_lost":
                        return "requeue"
            result = work.result()
        finally:
            if not work.done():
                work.cancel()
            await asyncio.gather(work, return_exceptions=True)

        if isinstance(result, str):
            retry = await self._store.schedule_retry(
                job.execution_id, claim.lease_token, result, self._retry_delay
            )
            return "ack" if retry in ("retry_scheduled", "finished") else "requeue"
        status = await self._store.complete(job.execution_id, claim.lease_token, result)
        if status == "invalid_result":
            failure = failed_result(
                job, claim.attempt_id, claim.result_id, "invalid_analyzer_result"
            )
            status = await self._store.complete(job.execution_id, claim.lease_token, failure)
        return "ack" if status == "finished" else "requeue"

    async def _analyze(self, claim: ClaimedExecution) -> AnalyzerResult | _RetryReason:
        job = claim.job
        analyzer = self._analyzers.get(job.analyzer_key)
        if analyzer is None:
            return failed_result(job, claim.attempt_id, claim.result_id, "unknown_analyzer")
        try:
            async with asyncio.timeout(job.timeout_seconds) as deadline:
                snapshot = await self._snapshots.open(job.project_id, job.snapshot_id)
                result = await analyzer.analyze(
                    job, snapshot, attempt_id=claim.attempt_id, result_id=claim.result_id
                )
            if deadline.expired():
                return "analysis_timeout"
        except TimeoutError:
            return "analysis_timeout"
        except FileNotFoundError, ValueError, TypeError:
            return failed_result(job, claim.attempt_id, claim.result_id, "invalid_analysis_input")
        except TransientAnalysisError, OSError:
            return "analysis_unavailable"
        except Exception:  # noqa: BLE001 - external adapters may raise errors containing source data.
            return "analyzer_error"

        if isinstance(result, AnalyzerResult):
            try:
                checked = AnalyzerResult.model_validate(result.model_dump(warnings=False))
            except ValueError:
                return failed_result(
                    job, claim.attempt_id, claim.result_id, "invalid_analyzer_result"
                )
            if matches_job(checked, job, claim.attempt_id, claim.result_id):
                return checked
        return failed_result(job, claim.attempt_id, claim.result_id, "invalid_analyzer_result")
