from secret_scanner.application.ports.scanning import SecretScanClient
from secret_scanner.domain.models import ScanRequest, ScanResult
from secret_scanner.infrastructure.clients.http import HttpSecretScanClient

__all__ = ["HttpSecretScanClient", "scan_secrets"]


async def scan_secrets(request: ScanRequest, client: SecretScanClient) -> ScanResult:
    return await client.scan(request)
