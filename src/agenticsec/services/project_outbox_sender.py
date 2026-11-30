import asyncio
import logging
from collections import deque
from collections.abc import Sequence
from datetime import timedelta

from agenticsec.project_runs.jobs import WorkerPool
from agenticsec.project_runs.models import RunModel
from agenticsec.project_runs.outbox import (
    DispatchOutcome,
    JobPublisher,
    OutboxStore,
    SettleResult,
)
from agenticsec.project_runs.port import RunStoreError

_LOG = logging.getLogger(__name__)


class SendResult(RunModel):
    outcome: DispatchOutcome
    settlement: SettleResult


class ProjectOutboxSender:
    def __init__(
        self,
        store: OutboxStore,
        publisher: JobPublisher,
        pools: Sequence[WorkerPool],
        *,
        retry_interval: timedelta = timedelta(seconds=1),
        max_retry_interval: timedelta = timedelta(seconds=30),
        confirm_timeout: timedelta = timedelta(seconds=5),
        idle_interval: timedelta = timedelta(milliseconds=250),
        stop: asyncio.Event | None = None,
    ) -> None:
        if not pools or len(set(pools)) != len(pools):
            raise ValueError("invalid_sender_pools")
        if (
            min(retry_interval, confirm_timeout, idle_interval) <= timedelta(0)
            or max_retry_interval < retry_interval
        ):
            raise ValueError("invalid_sender_interval")
        self._store = store
        self._publisher = publisher
        self._pools = deque(pools)
        self._retry_interval = retry_interval
        self._max_retry_interval = max_retry_interval
        self._confirm_timeout = confirm_timeout.total_seconds()
        self._idle_interval = idle_interval.total_seconds()
        self._stop = stop if stop is not None else asyncio.Event()

    def stop(self) -> None:
        self._stop.set()

    async def send_once(self) -> SendResult | None:
        loop = asyncio.get_running_loop()
        for _ in range(len(self._pools)):
            if self._stop.is_set():
                return None
            pool = self._pools[0]
            self._pools.rotate(-1)
            started = loop.time()
            claim = await self._store.claim_next(pool)
            if claim is None:
                continue

            remaining = claim.publish_window.total_seconds() - (loop.time() - started)
            outcome: DispatchOutcome = "expired"
            if remaining > 0:
                try:
                    async with asyncio.timeout(min(remaining, self._confirm_timeout)):
                        outcome = await self._publisher.publish(
                            claim.message,
                            worker_pool=claim.worker_pool,
                        )
                except OSError:
                    # A write may already have reached the broker.
                    outcome = "unknown"

            match outcome:
                case "confirmed" | "expired":
                    delay = timedelta(0)
                case "rejected":
                    # A full queue backs off per delivery while other pools continue.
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
            return SendResult(outcome=outcome, settlement=settlement)
        return None

    async def run(self) -> None:
        while not self._stop.is_set():
            try:
                result = await self.send_once()
            except RunStoreError:
                _LOG.warning("project_outbox_storage_error")
                result = None
            if result is None:
                try:
                    async with asyncio.timeout(self._idle_interval):
                        await self._stop.wait()
                except TimeoutError:
                    pass
