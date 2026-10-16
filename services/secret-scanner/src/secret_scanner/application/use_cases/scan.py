"""Shared application boundary for future HTTP and current local clients."""

import asyncio
import threading

from secret_scanner.application.errors import ScanUnavailableError
from secret_scanner.application.ports.scanning import ScannerBackend
from secret_scanner.domain.coordinates import span_offsets
from secret_scanner.domain.models import ScanRequest, ScanResult


class ScanService:
    def __init__(self, backend: ScannerBackend) -> None:
        self._backend = backend
        self._lock = threading.Lock()

    def execute(self, request: ScanRequest) -> ScanResult:
        # Single-flight protects the 8 GB development machine and mutable model runtimes.
        with self._lock:
            try:
                result = self._backend.scan(request)
            except Exception:  # noqa: BLE001 - redact all third-party exception types
                raise ScanUnavailableError from None
            if result.request_id != request.request_id or {
                f.path for f in result.coverage.files
            } != {f.path for f in request.files}:
                raise ScanUnavailableError
            sources = {file.path: file.content for file in request.files}
            try:
                for finding in result.findings:
                    span_offsets(sources[finding.path], finding.span)
            except (KeyError, ValueError):
                raise ScanUnavailableError from None
            return result


class LocalSecretScanClient:
    def __init__(self, service: ScanService) -> None:
        self._service = service

    async def scan(self, request: ScanRequest) -> ScanResult:
        return await asyncio.to_thread(self._service.execute, request)
