from typing import TypedDict

import httpx

from secret_scanner.application.errors import (
    ScanContractError,
    ScanOverloadedError,
    ScanTimeoutError,
    ScanUnavailableError,
)
from secret_scanner.application.use_cases.scan import validate_result
from secret_scanner.domain.models import BackendIdentity, ScanRequest, ScanResult
from secret_scanner.presentation.http.dto import (
    COVERAGE_HEADER,
    ErrorDTO,
    HealthDTO,
    ModelInfoDTO,
    ProcessResponseDTO,
)

MAX_RESPONSE_BYTES = 8_388_608
_MAX_STARTUP_BYTES = 16_384


class FilePayload(TypedDict):
    path: str
    content: str


class RequestPayload(TypedDict):
    request_id: str
    revision: str | None
    files: list[FilePayload]


def request_payload(request: ScanRequest) -> RequestPayload:
    return {
        "request_id": request.request_id,
        "revision": request.revision,
        "files": [{"path": f.path, "content": f.content.get_secret_value()} for f in request.files],
    }


def parse_response(status: int, body: bytes, request: ScanRequest) -> ScanResult:
    if status in {200, 503}:
        try:
            return parse_result(status, body, request)
        except Exception:  # noqa: BLE001
            if status == 200:
                raise ScanContractError from None
    try:
        error = ErrorDTO.model_validate_json(body)
    except Exception:  # noqa: BLE001
        raise ScanContractError from None
    expected = {
        413: "request_too_large",
        422: "invalid_request",
        429: "scan_overloaded",
        503: "scan_unavailable",
        504: "scan_timeout",
        408: "request_timeout",
        500: "internal_error",
    }
    if expected.get(status) != error.code:
        raise ScanContractError
    if status == 429:
        raise ScanOverloadedError
    if status in {408, 504}:
        raise ScanTimeoutError
    if status in {503, 500}:
        raise ScanUnavailableError
    raise ScanContractError


def parse_result(status: int, body: bytes, request: ScanRequest) -> ScanResult:
    result = ScanResult.model_validate(ProcessResponseDTO.model_validate_json(body).model_dump())
    validate_result(request, result)
    if (status == 503) != (result.status == "failed"):
        raise ValueError("status_mismatch")
    return result


async def _response_body(response: httpx.Response, limit: int) -> bytes:
    body = bytearray()
    async for chunk in response.aiter_bytes(chunk_size=16_384):
        if len(body) + len(chunk) > limit:
            raise ScanContractError
        body.extend(chunk)
    return bytes(body)


class HttpSecretScanClient:
    def __init__(
        self,
        endpoint: str,
        *,
        timeout: float = 125,
        coverage_semantics: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        from secret_scanner.infrastructure.registry.mlflow import validate_tracking_uri

        self._coverage_semantics = coverage_semantics
        self._client = httpx.AsyncClient(
            base_url=validate_tracking_uri(endpoint),
            timeout=httpx.Timeout(timeout, connect=5, pool=5),
            limits=httpx.Limits(max_connections=4, max_keepalive_connections=4),
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        )

    async def require_backend(self, expected: BackendIdentity) -> None:
        try:
            async with self._client.stream("GET", "/readyz") as response:
                response.raise_for_status()
                health = HealthDTO.model_validate_json(
                    await _response_body(response, _MAX_STARTUP_BYTES)
                )
            if health.status != "ready":
                raise ScanUnavailableError
            async with self._client.stream("GET", "/model-info") as response:
                response.raise_for_status()
                info = ModelInfoDTO.model_validate_json(
                    await _response_body(response, _MAX_STARTUP_BYTES)
                )
            if info.backend != expected:
                raise ScanContractError
        except httpx.TimeoutException:
            raise ScanTimeoutError from None
        except httpx.HTTPError:
            raise ScanUnavailableError from None
        except ValueError:
            raise ScanContractError from None

    async def scan(self, request: ScanRequest) -> ScanResult:
        try:
            async with self._client.stream(
                "POST", "/process", json=request_payload(request)
            ) as response:
                body = await _response_body(response, MAX_RESPONSE_BYTES)
                result = parse_response(response.status_code, body, request)
                if (
                    self._coverage_semantics is not None
                    and response.headers.get(COVERAGE_HEADER) != self._coverage_semantics
                ):
                    raise ScanContractError
                return result
        except httpx.TimeoutException:
            raise ScanTimeoutError from None
        except httpx.HTTPError:
            raise ScanUnavailableError from None

    async def aclose(self) -> None:
        await self._client.aclose()
