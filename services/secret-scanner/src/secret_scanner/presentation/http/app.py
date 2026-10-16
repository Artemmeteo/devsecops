"""Liveness only. Production process route and inference readiness arrive in stage 4."""

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from secret_scanner.presentation.http.dto import ErrorDTO, InvalidRequestError


async def invalid_request_handler(request: Request, exc: Exception) -> JSONResponse:
    del request
    if isinstance(exc, InvalidRequestError):
        return JSONResponse(
            status_code=413 if exc.error.code == "request_too_large" else 422,
            content=exc.error.model_dump(),
        )
    return JSONResponse(
        status_code=422,
        content=ErrorDTO(code="invalid_request", message="Request rejected").model_dump(),
    )


async def internal_error_handler(request: Request, exc: Exception) -> JSONResponse:
    del request, exc
    return JSONResponse(
        status_code=500,
        content=ErrorDTO(code="internal_error", message="Internal error").model_dump(),
    )


def create_app() -> FastAPI:
    app = FastAPI(title="Secret Scanner (foundation)", version="0.1.0", debug=False)
    app.add_exception_handler(RequestValidationError, invalid_request_handler)
    app.add_exception_handler(ValidationError, invalid_request_handler)
    app.add_exception_handler(InvalidRequestError, invalid_request_handler)
    app.add_exception_handler(Exception, internal_error_handler)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "alive"}

    @app.get("/readyz", status_code=503)
    async def readyz() -> dict[str, str]:
        return {"status": "not_ready", "reason": "inference_not_implemented"}

    return app
