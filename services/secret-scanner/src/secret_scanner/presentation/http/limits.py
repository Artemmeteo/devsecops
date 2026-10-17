import asyncio

from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from secret_scanner.presentation.http.dto import MAX_BODY_BYTES


class RequestLimits:
    def __init__(self, app: ASGIApp, *, body_timeout: float = 10, capacity: int = 4) -> None:
        self.app = app
        self.body_timeout = body_timeout
        self.capacity = capacity
        self.active = 0

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = False

        async def tracked_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        async def error(status: int, code: str, message: str) -> None:
            await JSONResponse({"code": code, "message": message}, status_code=status)(
                scope, receive, tracked_send
            )

        scanning = scope["path"] in {"/process", "/scan"} and scope["method"] == "POST"
        if scanning and self.active >= self.capacity:
            await error(429, "scan_overloaded", "Scan overloaded")
            return
        if scanning:
            self.active += 1
        try:
            if scanning:
                headers = dict(scope["headers"])
                if (
                    headers.get(b"content-type", b"").split(b";", 1)[0].strip().lower()
                    != b"application/json"
                ):
                    await error(422, "invalid_request", "Request rejected")
                    return
                length = headers.get(b"content-length")
                if length is not None:
                    if not length.isdigit():
                        await error(422, "invalid_request", "Request rejected")
                        return
                    if len(length) > 12 or int(length) > MAX_BODY_BYTES:
                        await error(413, "request_too_large", "Request rejected")
                        return
                body = bytearray()
                async with asyncio.timeout(self.body_timeout):
                    while True:
                        part = await receive()
                        if part["type"] == "http.disconnect":
                            return
                        chunk = part.get("body", b"")
                        if len(body) + len(chunk) > MAX_BODY_BYTES:
                            await error(413, "request_too_large", "Request rejected")
                            return
                        body.extend(chunk)
                        if not part.get("more_body", False):
                            break
                delivered = False

                async def bounded_receive() -> Message:
                    nonlocal delivered
                    if not delivered:
                        delivered = True
                        return {"type": "http.request", "body": bytes(body), "more_body": False}
                    return await receive()

                await self.app(scope, bounded_receive, tracked_send)
            else:
                await self.app(scope, receive, tracked_send)
        except TimeoutError:
            if not started:
                await error(408, "request_timeout", "Request timed out")
        except Exception:  # noqa: BLE001 - no exception chain or input reaches ASGI server logging
            if not started:
                await error(500, "internal_error", "Internal error")
        finally:
            if scanning:
                self.active -= 1
