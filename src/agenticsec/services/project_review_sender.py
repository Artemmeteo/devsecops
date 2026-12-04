"""Relay committed review outbox claims to the job publisher."""

import asyncio
import logging
from datetime import timedelta

from project_review.models import ReviewModel

from agenticsec.application.ports.project_review import (
    ReviewDispatchOutcome,
    ReviewJobPublisher,
    ReviewOutboxStore,
    ReviewSettleResult,
    ReviewStoreError,
)

_LOG = logging.getLogger(__name__)


class ReviewSendResult(ReviewModel):
    outcome: ReviewDispatchOutcome
    settlement: ReviewSettleResult


class ReviewOutboxSender:
    def __init__(
        self,
        store: ReviewOutboxStore,
        publisher: ReviewJobPublisher,
        *,
        retry_interval: timedelta = timedelta(seconds=1),
        max_retry_interval: timedelta = timedelta(seconds=30),
        confirm_timeout: timedelta = timedelta(seconds=5),
        idle_interval: timedelta = timedelta(milliseconds=250),
        stop: asyncio.Event | None = None,
    ) -> None:
        if (
            min(retry_interval, confirm_timeout, idle_interval) <= timedelta(0)
            or max_retry_interval < retry_interval
        ):
            raise ValueError("invalid_review_sender_interval")
        self._store = store
        self._publisher = publisher
        self._retry_interval = retry_interval
        self._max_retry_interval = max_retry_interval
        self._confirm_timeout = confirm_timeout.total_seconds()
        self._idle_interval = idle_interval.total_seconds()
        self._stop = stop if stop is not None else asyncio.Event()

    def stop(self) -> None:
        self._stop.set()

    async def send_once(self) -> ReviewSendResult | None:
        if self._stop.is_set():
            return None
        clock = asyncio.get_running_loop().time
        started = clock()
        claim = await self._store.claim_next()
        if claim is None:
            return None

        remaining = claim.publish_window.total_seconds() - (clock() - started)
        outcome: ReviewDispatchOutcome = "expired"
        if remaining > 0:
            try:
                async with asyncio.timeout(min(remaining, self._confirm_timeout)):
                    outcome = await self._publisher.publish(claim.message)
            except OSError:
                # The broker may have accepted the message before the confirmation was lost.
                outcome = "unknown"

        match outcome:
            case "confirmed" | "expired":
                delay = timedelta(0)
            case "rejected":
                delay = timedelta(
                    seconds=min(
                        self._max_retry_interval.total_seconds(),
                        self._retry_interval.total_seconds() * max(1, claim.publish_count),
                    )
                )
            case "unroutable":
                delay = self._max_retry_interval
            case "unknown":
                delay = self._retry_interval
        settlement = await self._store.settle(claim, outcome, delay)
        return ReviewSendResult(outcome=outcome, settlement=settlement)

    async def run(self) -> None:
        while not self._stop.is_set():
            try:
                result = await self.send_once()
            except ReviewStoreError:
                _LOG.warning("project_review_outbox_storage_error")
                result = None
            if result is None:
                try:
                    async with asyncio.timeout(self._idle_interval):
                        await self._stop.wait()
                except TimeoutError:
                    pass
