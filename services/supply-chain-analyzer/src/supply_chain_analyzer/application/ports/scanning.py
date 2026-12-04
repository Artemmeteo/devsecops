from collections.abc import Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from pydantic import Field

from supply_chain_analyzer.models import ScannerFailure, ScanReport, _Model
from supply_chain_analyzer.oci_layout import VerifiedLayout
from supply_chain_analyzer.registry import AuthorizedReference, RegistryImageRequest, ResolvedImage


class CliLimits(_Model):
    timeout_seconds: float = Field(gt=0, allow_inf_nan=False)
    max_stdout_bytes: int = Field(ge=0)
    max_stderr_bytes: int = Field(ge=0)


class CliResult(_Model):
    exit_code: int
    stdout: bytes = Field(repr=False, exclude=True)
    stderr: bytes = Field(repr=False, exclude=True)


class CliRunner(Protocol):
    async def run(
        self, argv: Sequence[str], *, cwd: Path, limits: CliLimits
    ) -> CliResult | ScannerFailure:
        """Run an approved scanner as argv with explicit environment and no network.

        The caller supplies a verified local working directory and arguments. The runner
        builds a clean environment from its own settings without inheriting parent
        variables, confines filesystem access to its
        runtime and staged inputs, and applies limits while reading. It reaps descendants
        on exit or cancellation and maps runner errors to stable codes.
        """
        ...


@dataclass(frozen=True)
class InspectManifest:
    reference: AuthorizedReference


@dataclass(frozen=True)
class CopyImage:
    image: ResolvedImage


class SkopeoRunner(Protocol):
    async def run_skopeo(
        self, operation: InspectManifest | CopyImage, *, cwd: Path, limits: CliLimits
    ) -> CliResult:
        """Use worker-only registry egress and reap all writers before returning or cancelling."""
        ...


class LockfileScanner(Protocol):
    async def scan(self, root: Path, lockfiles: tuple[Path, ...]) -> ScanReport | ScannerFailure:
        """Scan an inventory of lockfiles and selected metadata under the given root.

        Paths can be relative to the project root or absolute within it. Recognized
        unsupported paths are counted without being opened.
        """
        ...


class SbomScanner(Protocol):
    async def scan(
        self, sbom: Path, *, media_type: str | None = None
    ) -> ScanReport | ScannerFailure:
        """Statically scan a verified local SBOM file."""
        ...


class VerifiedImageFetcher(Protocol):
    def fetch(self, request: RegistryImageRequest) -> AbstractAsyncContextManager[VerifiedLayout]:
        """Keep the verified local layout alive for the duration of a scan."""
        ...


class ImageScanner(Protocol):
    async def scan(self, image: VerifiedLayout) -> ScanReport | ScannerFailure:
        """Statically scan an OCI layout while it is under exclusive worker ownership."""
        ...
