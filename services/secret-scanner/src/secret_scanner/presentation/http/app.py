import asyncio
from collections.abc import AsyncGenerator, Callable
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from secret_scanner.application.errors import (
    ScanOverloadedError,
    ScanTimeoutError,
    ScanUnavailableError,
)
from secret_scanner.application.use_cases.scan import LocalSecretScanClient, ScanService
from secret_scanner.bootstrap.runtime import Runtime, load_runtime
from secret_scanner.bootstrap.settings import Settings, load_settings
from secret_scanner.domain.base import ValueModel
from secret_scanner.domain.models import BackendIdentity
from secret_scanner.presentation.http.dto import (
    ErrorDTO,
    InvalidRequestError,
    ProcessRequestDTO,
    ProcessResponseDTO,
)
from secret_scanner.presentation.http.limits import RequestLimits


class HealthDTO(ValueModel):
    status: Literal["alive", "ready", "not_ready"]


class ModelInfoDTO(ValueModel):
    backend: BackendIdentity
    variant: str | None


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


def create_app(
    *,
    settings: Settings | None = None,
    runtime_factory: Callable[[Settings], Runtime] = load_runtime,
    process_path: str = "/process",
) -> FastAPI:
    config = settings or load_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
        app.state.ready = False
        try:
            runtime = await asyncio.to_thread(runtime_factory, config)
        except Exception:  # noqa: BLE001
            raise RuntimeError(
                "selected_backend_startup_failed: check champion bundle, dependencies and HMAC key"
                if config.backend == "custom"
                else "selected_backend_startup_failed: scanner service unavailable or incompatible"
            ) from None
        client = LocalSecretScanClient(ScanService(runtime.backend), timeout=config.request_timeout)
        app.state.runtime = runtime
        app.state.client = client
        app.state.ready = True
        try:
            yield
        finally:
            app.state.ready = False
            await client.aclose()
            try:
                await asyncio.to_thread(runtime.close)
            finally:
                app.state.runtime = None
                app.state.client = None

    app = FastAPI(title="Secret Scanner", version="0.4.0", debug=False, lifespan=lifespan)
    app.state.ready = False
    app.add_middleware(
        RequestLimits, body_timeout=config.body_timeout, capacity=config.max_http_requests
    )
    app.add_exception_handler(RequestValidationError, invalid_request_handler)
    app.add_exception_handler(ValidationError, internal_error_handler)
    app.add_exception_handler(InvalidRequestError, invalid_request_handler)

    @app.get("/healthz", response_model=HealthDTO)
    async def healthz() -> HealthDTO:
        return HealthDTO(status="alive")

    @app.get("/readyz", response_model=HealthDTO, responses={503: {"model": HealthDTO}})
    async def readyz() -> JSONResponse:
        return JSONResponse(
            {"status": "ready" if app.state.ready else "not_ready"},
            status_code=200 if app.state.ready else 503,
        )

    @app.get("/model-info", response_model=ModelInfoDTO, responses={503: {"model": ErrorDTO}})
    async def model_info() -> JSONResponse:
        if not app.state.ready:
            return JSONResponse(
                {"code": "scan_unavailable", "message": "Scan unavailable"}, status_code=503
            )
        runtime = app.state.runtime
        return JSONResponse(
            ModelInfoDTO(backend=runtime.identity, variant=runtime.variant).model_dump(mode="json")
        )

    @app.post(
        process_path,
        response_model=ProcessResponseDTO,
        responses={
            503: {"model": ProcessResponseDTO | ErrorDTO},
            **{code: {"model": ErrorDTO} for code in (408, 413, 422, 429, 500, 504)},
        },
    )
    async def process(body: ProcessRequestDTO) -> JSONResponse:
        try:
            request = body.to_domain()
        except ValidationError:
            raise InvalidRequestError from None
        if not app.state.ready:
            return JSONResponse(
                {"code": "scan_unavailable", "message": "Scan unavailable"}, status_code=503
            )
        try:
            result = await app.state.client.scan(request)
        except ScanOverloadedError:
            return JSONResponse(
                {"code": "scan_overloaded", "message": "Scan overloaded"}, status_code=429
            )
        except ScanTimeoutError:
            return JSONResponse(
                {"code": "scan_timeout", "message": "Scan timed out"}, status_code=504
            )
        except ScanUnavailableError:
            return JSONResponse(
                {"code": "scan_unavailable", "message": "Scan unavailable"}, status_code=503
            )
        return JSONResponse(
            ProcessResponseDTO.from_domain(result).model_dump(mode="json"),
            status_code=503 if result.status == "failed" else 200,
        )

    return app
