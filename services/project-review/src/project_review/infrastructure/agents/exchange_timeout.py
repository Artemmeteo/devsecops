import asyncio
from collections.abc import Generator
from contextlib import contextmanager
from contextvars import ContextVar

import httpx2

_exchange_seconds: ContextVar[float | None] = ContextVar("review_exchange_seconds", default=None)


@contextmanager
def review_exchange_timeout(seconds: float) -> Generator[None]:
    token = _exchange_seconds.set(seconds)
    try:
        yield
    finally:
        _exchange_seconds.reset(token)


class ReviewExchangeTimeoutTransport(httpx2.AsyncBaseTransport):
    """Bound the full HTTP exchange for a non-streaming v2 request."""

    def __init__(self, transport: httpx2.AsyncBaseTransport) -> None:
        self._transport = transport

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        seconds = _exchange_seconds.get()
        if seconds is None:
            return await self._transport.handle_async_request(request)

        timer = asyncio.timeout(seconds)
        response: httpx2.Response | None = None
        try:
            async with timer:
                response = await self._transport.handle_async_request(request)
                await response.aread()
        except TimeoutError:
            if not timer.expired():
                raise
            raise httpx2.ReadTimeout("review_model_network_timeout", request=request) from None
        finally:
            if response is not None:
                await response.aclose()
        return response

    async def aclose(self) -> None:
        await self._transport.aclose()
