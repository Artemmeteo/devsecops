"""Process-local rolling budget for non-streaming chat completions."""

import asyncio
import time
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import httpx2
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .settings import MAX_OUTPUT_TOKENS


class _RequestBudget(BaseModel):
    model_config = ConfigDict(strict=True, hide_input_in_errors=True)

    max_completion_tokens: int | None = Field(default=None, gt=0, le=MAX_OUTPUT_TOKENS)
    max_tokens: int | None = Field(default=None, gt=0, le=MAX_OUTPUT_TOKENS)
    n: int = Field(default=1, ge=1, le=1)


class _Usage(BaseModel):
    model_config = ConfigDict(strict=True, hide_input_in_errors=True)

    total_tokens: int | None = Field(default=None, ge=0)
    prompt_tokens: int | None = Field(default=None, ge=0)
    completion_tokens: int | None = Field(default=None, ge=0)


class _Response(BaseModel):
    usage: _Usage | None = None


@dataclass
class _Reservation:
    expires: float
    tokens: int

    def reconcile(self, body: bytes) -> None:
        try:
            usage = _Response.model_validate_json(body).usage
        except ValidationError:
            return
        if usage is None:
            return
        total = usage.total_tokens
        if usage.prompt_tokens is not None and usage.completion_tokens is not None:
            total = max(total or 0, usage.prompt_tokens + usage.completion_tokens)
        if total is not None:
            self.tokens = total


class EducationTransport(httpx2.AsyncBaseTransport):
    def __init__(
        self,
        transport: httpx2.AsyncBaseTransport,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._transport = transport
        self._clock = clock
        self._sleep = sleep
        self._slots = asyncio.Semaphore(2)
        self._window: deque[_Reservation] = deque()

    async def _reserve(self, tokens: int) -> _Reservation:
        if tokens > 100_000:
            raise ValueError("education_request_exceeds_window")
        while True:
            now = self._clock()
            while self._window and self._window[0].expires <= now:
                self._window.popleft()
            # No suspension between the budget check and reservation on this event loop.
            used = sum(item.tokens for item in self._window)
            if len(self._window) < 20 and used + tokens <= 100_000:
                entry = _Reservation(now + 60, tokens)
                self._window.append(entry)
                return entry
            await self._sleep(self._window[0].expires - now)

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        body = await request.aread()
        budget = _RequestBudget.model_validate_json(body)
        output = max(budget.max_completion_tokens or 0, budget.max_tokens or 0)
        if not output:
            raise ValueError("education_output_limit_required")
        async with self._slots:
            reservation = await self._reserve(len(body) + 256 + output)
            response = await self._transport.handle_async_request(request)
            try:
                payload = await response.aread()
                reservation.reconcile(payload)
            finally:
                await response.aclose()
            return response

    async def aclose(self) -> None:
        await self._transport.aclose()
