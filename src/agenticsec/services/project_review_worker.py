"""Execute a saved project review under a renewable lease."""

import asyncio
import logging
from datetime import timedelta
from typing import Literal

from project_review.application.errors import (
    PermanentRoleError,
    ReviewWorkflowError,
    TransientRoleError,
)
from project_review.application.ports import ReviewReportReader, ReviewReportUnavailableError
from project_review.models import ReviewInput, ReviewResult

from agenticsec.application.ports.project_review import (
    ReviewExecutionClaim,
    ReviewExecutionStore,
    ReviewJobMessage,
    ReviewRunner,
    ReviewStoreError,
)
from agenticsec.application.ports.project_review_telemetry import (
    NO_TELEMETRY,
    AttemptObservation,
    Disposition,
    ProjectReviewTelemetry,
    track,
)
from agenticsec.project_runs.project_pilot_profile import PROJECT_PILOT

_LOG = logging.getLogger(__name__)


class ProjectReviewWorker:
    def __init__(
        self,
        store: ReviewExecutionStore,
        reader: ReviewReportReader,
        workflow: ReviewRunner,
        *,
        renew_interval: timedelta,
        execution_timeout: timedelta,
        retry_delay: timedelta,
        allowed_metadata_projects: frozenset[str] | None = None,
        allowed_excerpt_projects: frozenset[str] = frozenset(),
        telemetry: ProjectReviewTelemetry = NO_TELEMETRY,
        busy_wait: timedelta = timedelta(seconds=1),
        busy_poll_interval: timedelta = timedelta(milliseconds=200),
    ) -> None:
        if min(renew_interval, execution_timeout, busy_poll_interval) <= timedelta(0) or min(
            retry_delay, busy_wait
        ) < timedelta(0):
            raise ValueError("invalid_review_worker_interval")
        self._telemetry = telemetry
        self._store = store
        self._reader = reader
        self._workflow = workflow
        self._allowed_metadata_projects = allowed_metadata_projects
        self._allowed_excerpt_projects = allowed_excerpt_projects
        self._renew_interval = renew_interval.total_seconds()
        self._timeout = execution_timeout.total_seconds()
        self._retry_delay = retry_delay
        self._busy_wait = busy_wait.total_seconds()
        self._poll = busy_poll_interval.total_seconds()

    async def handle(self, message: ReviewJobMessage) -> Disposition:
        clock = asyncio.get_running_loop().time
        started = clock()
        outcome: Disposition | Literal["interrupted"] = "interrupted"
        try:
            outcome = await self._handle(message)
            return outcome
        finally:
            _LOG.info(
                "project_review review_id=%s generation=%d stage=delivery "
                "outcome=%s duration_ms=%.1f",
                message.review_id,
                message.dispatch_generation,
                outcome,
                (clock() - started) * 1000,
            )

    async def _handle(self, message: ReviewJobMessage) -> Disposition:
        clock = asyncio.get_running_loop().time
        until = clock() + self._busy_wait
        try:
            while (claim := await self._store.claim(message)) == "busy":
                remaining = until - clock()
                if remaining <= 0:
                    return "requeue"
                await asyncio.sleep(min(remaining, self._poll))
            if isinstance(claim, ReviewExecutionClaim):
                if claim.message != message:
                    return "requeue"
                with track(
                    lambda: self._telemetry.attempt(
                        review_id=message.review_id,
                        dispatch_generation=message.dispatch_generation,
                        attempt_count=claim.attempt_count,
                    ),
                    AttemptObservation(),
                ) as span:
                    return await self._run_claim(claim, span)
        except ReviewStoreError, OSError:
            return "requeue"
        return "ack" if claim in ("superseded", "finished", "failed") else "reject"

    async def _execute(self, claim: ReviewExecutionClaim) -> ReviewResult | str:
        if claim.workflow_version != 1:
            return "review_unsupported_workflow_version"
        data_mode = claim.data_mode
        if data_mode is None:
            return "review_invalid_data_mode"
        project = claim.scan.project_id
        allowed = self._allowed_metadata_projects
        if allowed is not None and project not in allowed:
            return "review_metadata_denied"
        if data_mode == "approved_excerpts" and (
            claim.scan.profile_id == PROJECT_PILOT.profile_id
            or project not in self._allowed_excerpt_projects
        ):
            return "review_excerpts_denied"
        async with asyncio.timeout(self._timeout) as deadline:
            report = await self._reader.get_report(claim.scan.run_id, frozenset({project}))
            if report is None:
                return "review_report_missing"
            if report == "not_ready":
                raise ReviewReportUnavailableError()
            if report.scan != claim.scan:
                return "review_scan_mismatch"
            review = ReviewInput(
                review_id=claim.message.review_id,
                report=report,
                workflow_version=claim.workflow_version,
                data_mode=data_mode,
            )
            result = await self._workflow.run(review)
        if deadline.expired():
            raise TimeoutError
        return result if isinstance(result, ReviewResult) else "invalid_review_result"

    async def _run_claim(
        self, claim: ReviewExecutionClaim, span: AttemptObservation
    ) -> Disposition:
        message, token = claim.message, claim.lease_token
        work = asyncio.create_task(self._execute(claim))
        try:
            while not work.done():
                done, _ = await asyncio.wait((work,), timeout=self._renew_interval)
                if not done:
                    renewal = await self._store.renew(message, token)
                    span.renewal = renewal
                    if renewal != "renewed":
                        return "requeue"
        finally:
            if not work.done():
                work.cancel()
            await asyncio.gather(work, return_exceptions=True)

        delay = self._retry_delay
        try:
            result = work.result()
        except TimeoutError:
            retry = "review_timeout"
        except ReviewReportUnavailableError:
            retry = "review_report_unavailable"
        except TransientRoleError as exc:
            retry = "review_role_unavailable"
            delay = max(delay, exc.retry_after or timedelta(0))
        except OSError:
            retry = "review_unavailable"
        except ReviewWorkflowError as exc:
            return await self._fail(claim, span, exc.code)
        except PermanentRoleError:
            return await self._fail(claim, span, "review_role_failed")
        except Exception:  # noqa: BLE001 - role and reader errors can embed private input.
            return await self._fail(claim, span, "review_execution_failed")
        else:
            if isinstance(result, str):
                return await self._fail(claim, span, result)
            status = await self._store.complete(message, token, result)
            span.completion = status
            if status == "invalid_result":
                return await self._fail(claim, span, "invalid_review_result")
            return "ack" if status == "finished" else "requeue"
        scheduled = await self._store.schedule_retry(message, token, retry, delay)
        span.retry = scheduled
        return "ack" if scheduled in ("retry_scheduled", "failed") else "requeue"

    async def _fail(
        self, claim: ReviewExecutionClaim, span: AttemptObservation, reason: str
    ) -> Disposition:
        status = await self._store.fail(claim.message, claim.lease_token, reason)
        span.failure = status
        _LOG.info(
            "project_review review_id=%s stage=failure outcome=%s code=%s",
            claim.message.review_id,
            status,
            reason,
        )
        return "ack" if status == "failed" else "requeue"
