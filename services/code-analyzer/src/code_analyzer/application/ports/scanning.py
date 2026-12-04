from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field

from code_analyzer.models import NormalizedSemgrepOutput
from code_analyzer.scope import SemgrepSourceInventory


class CliLimits(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True, allow_inf_nan=False)

    timeout_seconds: float = Field(default=60, gt=0)
    max_stdout_bytes: int = Field(default=1024**2, ge=0)
    max_stderr_bytes: int = Field(default=1024**2, ge=0)
    stop_grace_seconds: float = Field(default=1, ge=0)


@dataclass(frozen=True)
class CliResult:
    exit_code: int
    stdout: bytes = field(repr=False)
    stderr: bytes = field(repr=False)


class CliRunner(Protocol):
    async def run(
        self, argv: Sequence[str], *, cwd: Path, env: Mapping[str, str], limits: CliLimits
    ) -> CliResult:
        """Use exactly this environment and apply the time and output limits.

        Reap the subprocess and its descendants before returning control to the caller,
        including on failure or cancellation.
        """
        ...


class SourceScanner(Protocol):
    async def scan(
        self,
        tree_root: Path,
        runtime: Path,
        inventory: SemgrepSourceInventory,
        *,
        max_target_bytes: int,
    ) -> NormalizedSemgrepOutput:
        """Scan a staged tree containing only the selected, verified source files."""
        ...
