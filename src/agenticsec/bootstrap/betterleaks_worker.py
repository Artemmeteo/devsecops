import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from secret_scanner.application.errors import ScanUnavailableError
from secret_scanner.domain.models import BackendIdentity
from secret_scanner.infrastructure.clients.http import HttpSecretScanClient
from secret_scanner.presentation.http.dto import NATIVE_COVERAGE_V1

from agenticsec.config import BetterleaksSettings
from agenticsec.infrastructure.analyzers.betterleaks import BetterleaksAnalyzer

_CATALOG = (
    Path(__file__).resolve().parents[3]
    / "services/secret-scanner/scanners/betterleaks-catalog.json"
)


class BetterleaksStartupError(ValueError):
    """The configured scanner is unavailable or incompatible with the worker."""


@asynccontextmanager
async def open_betterleaks_analyzer(
    settings: BetterleaksSettings, startup_timeout: float
) -> AsyncIterator[BetterleaksAnalyzer]:
    expected = BackendIdentity(
        name="betterleaks",
        version=settings.expected_engine_version,
        rules_version=settings.expected_rules_version,
    )
    client = HttpSecretScanClient(
        str(settings.origin),
        timeout=settings.client_timeout_seconds,
        coverage_semantics=NATIVE_COVERAGE_V1,
    )
    try:
        try:
            async with asyncio.timeout(startup_timeout):
                analyzer = await asyncio.to_thread(
                    BetterleaksAnalyzer,
                    client,
                    catalog_path=_CATALOG,
                    rules_path=_CATALOG.with_name("betterleaks.toml"),
                    expected=expected,
                )
                await client.require_backend(expected)
        except ScanUnavailableError, OSError, ValueError:
            raise BetterleaksStartupError("betterleaks_startup_failed") from None
        yield analyzer
    finally:
        await client.aclose()
