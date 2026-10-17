import threading

from secret_scanner.application.errors import ScanUnavailableError
from secret_scanner.application.execution import BoundedExecutor
from secret_scanner.application.ports.scanning import ScannerBackend
from secret_scanner.domain.coordinates import span_offsets
from secret_scanner.domain.models import ScanRequest, ScanResult


class ScanService:
    def __init__(self, backend: ScannerBackend) -> None:
        self._backend = backend
        self._lock = threading.Lock()

    def execute(self, request: ScanRequest) -> ScanResult:
        with self._lock:
            try:
                result = self._backend.scan(request)
            except ScanUnavailableError:
                raise
            except Exception:  # noqa: BLE001 - redact all third-party exception types
                raise ScanUnavailableError from None
            return validate_result(request, result)


def validate_result(request: ScanRequest, result: ScanResult) -> ScanResult:
    if result.request_id != request.request_id or {f.path for f in result.coverage.files} != {
        f.path for f in request.files
    }:
        raise ScanUnavailableError
    sources = {file.path: file.content for file in request.files}
    try:
        for finding in result.findings:
            span_offsets(sources[finding.path], finding.span)
            if (result.backend.name == "custom") != (finding.native is None):
                raise ScanUnavailableError
            if finding.native is not None and finding.native.backend != result.backend.name:
                raise ScanUnavailableError
    except (KeyError, ValueError):
        raise ScanUnavailableError from None
    return result


class LocalSecretScanClient:
    def __init__(self, service: ScanService, *, timeout: float = 120) -> None:
        self._service = service
        self._executor = BoundedExecutor(timeout=timeout)

    async def scan(self, request: ScanRequest) -> ScanResult:
        return await self._executor.run(lambda: self._service.execute(request))

    async def aclose(self) -> None:
        await self._executor.aclose()
