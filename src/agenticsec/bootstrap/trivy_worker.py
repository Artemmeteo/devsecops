import asyncio
import os
import platform
from importlib.metadata import PackageNotFoundError, distribution
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

from config_analyzer.models import ConfigScanLimits
from config_analyzer.ports import ConfigCliError, ConfigCliLimits
from config_analyzer.trivy import TrivyConfigScanner
from config_analyzer.trivy import TrivyConfigSettings as ScannerSettings
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from agenticsec.config import TrivyConfigSettings
from agenticsec.infrastructure.analyzers.trivy_config import (
    TrivyBinaryDigestError,
    TrivyCliRunner,
    TrivyConfigAnalyzer,
    TrivyRelease,
)
from agenticsec.project_inputs.models import Digest
from agenticsec.project_runs.trivy_profile import TRIVY_VERSION

_RELEASE_RESOURCE = "_agenticsec_config_analyzer_data/trivy-release.json"
_ARCHITECTURES = {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}


class TrivyStartupError(ValueError):
    """A safe startup failure before registering the consumer."""


class _ReleaseData(BaseModel):
    model_config = ConfigDict(strict=True, hide_input_in_errors=True)


class _Checks(_ReleaseData):
    source: Literal["embedded"]


class _Archive(_ReleaseData):
    binary_sha256: Digest


class _ReleaseManifest(_ReleaseData):
    version: str
    checks: _Checks
    linux: dict[str, _Archive]


class _ReportedVersion(_ReleaseData):
    version: str = Field(alias="Version")


def _load_release() -> TrivyRelease:
    architecture = _ARCHITECTURES.get(platform.machine())
    if platform.system() != "Linux" or architecture is None:
        raise TrivyStartupError("trivy_unsupported_worker_platform")
    try:
        manifest_path = distribution("agenticsec-config-analyzer").locate_file(_RELEASE_RESOURCE)
        manifest = _ReleaseManifest.model_validate_json(manifest_path.read_bytes())
        digest = manifest.linux[architecture].binary_sha256
    except PackageNotFoundError, OSError, ValidationError, KeyError:
        raise TrivyStartupError("trivy_release_manifest_invalid") from None
    if manifest.version != TRIVY_VERSION:
        raise TrivyStartupError("trivy_release_version_mismatch")
    return TrivyRelease(binary_sha256=digest)


async def _probe_worker(
    config: TrivyConfigSettings, runner: TrivyCliRunner, startup_timeout: float
) -> None:
    if not config.executable.is_file() or not os.access(config.executable, os.X_OK):
        raise TrivyStartupError("trivy_executable_unavailable")
    if not config.sandbox_executable.is_file() or not os.access(config.sandbox_executable, os.X_OK):
        raise TrivyStartupError("trivy_sandbox_unavailable")
    try:
        directory = TemporaryDirectory(prefix="trivy-startup-", dir=config.staging_root)
    except OSError:
        raise TrivyStartupError("trivy_staging_unavailable") from None

    try:
        with directory as temporary_path:
            root = Path(temporary_path)
            tree, scratch = root / "tree", root / "scratch"
            tree.mkdir(mode=0o700)
            scratch.mkdir(mode=0o700)
            home, tmp = scratch / "home", scratch / "tmp"
            home.mkdir(mode=0o700)
            tmp.mkdir(mode=0o700)
            async with asyncio.timeout(startup_timeout):
                result = await runner.run(
                    (str(config.executable), "--config", "", "--version", "--format", "json"),
                    cwd=tree,
                    env={"HOME": str(home), "TMPDIR": str(tmp)},
                    limits=ConfigCliLimits(
                        timeout_seconds=startup_timeout,
                        max_stdout_bytes=4096,
                        max_stderr_bytes=4096,
                    ),
                )
    except TrivyBinaryDigestError:
        raise TrivyStartupError("trivy_binary_digest_mismatch") from None
    except TimeoutError:
        raise TrivyStartupError("trivy_startup_timeout") from None
    except ConfigCliError as exc:
        raise TrivyStartupError(f"trivy_startup_{exc.reason}") from None
    except OSError:
        raise TrivyStartupError("trivy_staging_unavailable") from None

    if result.exit_code != 0:
        raise TrivyStartupError("trivy_version_probe_failed")
    try:
        version = _ReportedVersion.model_validate_json(result.stdout).version
    except ValidationError:
        raise TrivyStartupError("trivy_version_probe_invalid") from None
    if version != TRIVY_VERSION:
        raise TrivyStartupError("trivy_binary_version_mismatch")


async def create_trivy_analyzer(
    config: TrivyConfigSettings, *, startup_timeout: float
) -> TrivyConfigAnalyzer:
    release = _load_release()
    runner = TrivyCliRunner(release, sandbox_executable=config.sandbox_executable)
    await _probe_worker(config, runner, startup_timeout)
    scanner = TrivyConfigScanner(
        runner,
        ScannerSettings(
            executable=config.executable,
            limits=ConfigCliLimits(
                timeout_seconds=config.timeout_seconds,
                max_stdout_bytes=config.max_stdout_bytes,
                max_stderr_bytes=config.max_stderr_bytes,
            ),
        ),
    )
    return TrivyConfigAnalyzer(
        scanner, staging_root=config.staging_root, limits=ConfigScanLimits(), release=release
    )
