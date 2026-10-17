# ruff: noqa: TRY301, TRY300

from typing import Literal

import httpx

from secret_scanner.application.errors import (
    ScanContractError,
    ScanTimeoutError,
    ScanUnavailableError,
)
from secret_scanner.domain.models import BackendIdentity, ScanRequest, ScanResult
from secret_scanner.infrastructure.clients.http import (
    MAX_RESPONSE_BYTES,
    parse_response,
    request_payload,
)
from secret_scanner.infrastructure.registry.mlflow import validate_tracking_uri


class HttpScannerBackend:
    def __init__(
        self,
        endpoint: str,
        backend: Literal["credsweeper", "betterleaks"],
        version: str,
        timeout: float = 100,
    ) -> None:
        self.backend = backend
        self.version = version
        self.client = httpx.Client(
            base_url=validate_tracking_uri(endpoint),
            timeout=httpx.Timeout(timeout, connect=5, pool=5),
            limits=httpx.Limits(max_connections=1, max_keepalive_connections=1),
            follow_redirects=False,
            trust_env=False,
        )

    def ready(self) -> BackendIdentity:
        try:
            with self.client.stream("GET", "/readyz") as response:
                body = bytearray()
                for chunk in response.iter_bytes():
                    body.extend(chunk)
                    if len(body) > 16384:
                        raise ScanUnavailableError
                if response.status_code != 200:
                    raise ScanUnavailableError
            import json

            data = json.loads(body)
            identity = BackendIdentity.model_validate(data["backend"])
            if (
                data["status"] != "ready"
                or identity.name != self.backend
                or identity.version != self.version
            ):
                raise ScanUnavailableError
            return identity
        except httpx.TimeoutException:
            raise ScanTimeoutError from None
        except ScanUnavailableError:
            raise
        except Exception:  # noqa: BLE001 - redact untrusted exception details
            raise ScanUnavailableError from None

    def scan(self, request: ScanRequest) -> ScanResult:
        try:
            with self.client.stream("POST", "/scan", json=request_payload(request)) as response:
                body = bytearray()
                for chunk in response.iter_bytes():
                    body.extend(chunk)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise ScanContractError
                result = parse_response(response.status_code, bytes(body), request)
            if (
                result.backend.name != self.backend
                or result.backend.version != self.version
                or result.backend.model is not None
            ):
                raise ScanContractError
            if any(f.decision_source != "external_scanner" for f in result.findings):
                raise ScanContractError
            return result
        except httpx.TimeoutException:
            raise ScanTimeoutError from None
        except ScanUnavailableError:
            raise
        except Exception:  # noqa: BLE001 - redact untrusted exception details
            raise ScanUnavailableError from None

    def close(self) -> None:
        self.client.close()
