import logging
import time
import uuid

from fastapi import Request, status
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import JSONResponse, Response

from agenticsec.logging_config import REQUEST_ID

log = logging.getLogger(__name__)


class RequestContextMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        """Обработать запрос в изолированном logging-контексте."""
        request_id = uuid.uuid4().hex
        token = REQUEST_ID.set(request_id)
        started_at = time.perf_counter()
        try:
            response = await call_next(request)
        except Exception:
            elapsed_ms = (time.perf_counter() - started_at) * 1000
            log.exception(
                "%s %s завершился необработанной ошибкой за %.3f мс",
                request.method,
                request.url.path,
                elapsed_ms,
            )
            return JSONResponse(
                {"detail": "Internal Server Error"},
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                headers={"X-Request-ID": request_id},
            )
        else:
            elapsed_ms = (time.perf_counter() - started_at) * 1000
            response.headers["X-Request-ID"] = request_id
            log.info(
                "%s %s -> %d за %.3f мс",
                request.method,
                request.url.path,
                response.status_code,
                elapsed_ms,
            )
            return response
        finally:
            REQUEST_ID.reset(token)
