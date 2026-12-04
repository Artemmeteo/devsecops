from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Protocol

from pydantic import Field

from config_analyzer.models import CliFailure, _Model


class ConfigCliError(RuntimeError):
    """A runner failure with a stable, safe reason code."""

    def __init__(self, reason: CliFailure) -> None:
        super().__init__(reason)
        self.reason = reason


class ConfigCliLimits(_Model):
    timeout_seconds: float = Field(default=60, gt=0, allow_inf_nan=False)
    max_stdout_bytes: int = Field(default=4 * 1024**2, ge=0)
    max_stderr_bytes: int = Field(default=256 * 1024, ge=0)


class ConfigCliResult(_Model):
    exit_code: int
    stdout: bytes = Field(repr=False, exclude=True)
    stderr: bytes = Field(repr=False, exclude=True)


class ConfigCliRunner(Protocol):
    async def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        limits: ConfigCliLimits,
    ) -> ConfigCliResult:
        """Run with exactly this environment, a read-only tree and no network.

        Restrict filesystem access to the runtime and per-scan inputs. On limit exhaustion
        or temporary unavailability raise ConfigCliError. Reap the process and descendants
        before returning or propagating failure or cancellation.
        """
        ...
