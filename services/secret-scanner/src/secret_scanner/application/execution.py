import asyncio
import threading
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from typing import TypeVar

from secret_scanner.application.errors import (
    ScanOverloadedError,
    ScanTimeoutError,
    ScanUnavailableError,
)

T = TypeVar("T")


class BoundedExecutor:
    def __init__(self, workers: int = 1, timeout: float = 120) -> None:
        self._executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="secret-scan")
        self._slots = threading.BoundedSemaphore(workers)
        self._guard = threading.Lock()
        self._closed = False
        self.timeout = timeout

    async def run(self, operation: Callable[[], T]) -> T:
        with self._guard:
            if self._closed:
                raise ScanUnavailableError
            if not self._slots.acquire(blocking=False):
                raise ScanOverloadedError
            try:
                future = self._executor.submit(operation)
            except Exception:  # noqa: BLE001 - redact untrusted exception details
                self._slots.release()
                raise ScanUnavailableError from None
        future.add_done_callback(self._finished)
        wrapped = asyncio.wrap_future(future)
        wrapped.add_done_callback(lambda f: f.exception() if not f.cancelled() else None)
        try:
            return await asyncio.wait_for(asyncio.shield(wrapped), timeout=self.timeout)
        except TimeoutError:
            raise ScanTimeoutError from None

    def _finished(self, future: Future[T]) -> None:
        self._slots.release()

    async def aclose(self) -> None:
        with self._guard:
            self._closed = True
        await asyncio.to_thread(self._executor.shutdown, wait=True, cancel_futures=False)
