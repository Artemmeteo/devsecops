"""One pinned offline scanner and DB release per runner. Registry transport lives separately."""

import asyncio
import re
import signal
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

from supply_chain_analyzer.application.ports.scanning import CliLimits, CliResult
from supply_chain_analyzer.databases import (
    Database,
    DatabaseBundle,
    DatabaseError,
    check_database_age,
)
from supply_chain_analyzer.grype import grype_arguments
from supply_chain_analyzer.local_files import InputLimitError, read_bounded_file
from supply_chain_analyzer.models import ScannerFailure
from supply_chain_analyzer.runtime_files import RUNTIME
from supply_chain_analyzer.trivy_fs import trivy_fs_arguments
from supply_chain_analyzer.trivy_image import trivy_image_arguments

from agenticsec.infrastructure.analyzers import cli

type Mode = Literal["fs", "image", "sbom"]
REQUIRED: dict[Mode, tuple[Database, ...]] = {
    "fs": ("trivy-vuln",),
    "image": ("trivy-vuln", "trivy-java"),
    "sbom": ("grype",),
}


def _collect_inventory(scratch: Path, cwd: Path, limit: int) -> None:
    try:
        data = read_bounded_file(scratch, Path("inventory.json"), limit)
    except FileNotFoundError:
        return  # The scanner reports unverified import coverage.
    with (cwd / "inventory.json").open("xb") as target:
        target.write(data)


@dataclass(frozen=True)
class SupplyChainCliRunner:
    mode: Mode
    binary: Path
    launcher: Path
    workspace: Path
    scratch_root: Path
    forbidden_file: Path = field(repr=False)
    bundle: DatabaseBundle
    max_age: timedelta

    @property
    def cache(self) -> Path:
        return self.bundle.root / ("grype" if self.mode == "sbom" else "trivy")

    def _approved(self, argv: tuple[str, ...], cwd: Path, limits: CliLimits) -> bool:
        if self.mode == "fs":
            return argv == trivy_fs_arguments(self.binary, self.cache, limits)
        if self.mode == "sbom":
            return argv == grype_arguments(self.binary, cwd)
        return (
            len(argv) >= 4
            and re.fullmatch(r"\.@sha256:[0-9a-f]{64}", argv[3]) is not None
            and argv == trivy_image_arguments(self.binary, self.cache, limits, argv[3])
        )

    async def probe(self, limits: CliLimits) -> CliResult | ScannerFailure:
        with TemporaryDirectory(dir=self.workspace) as work:
            # Both upstream binaries support --version. Use the same sandbox as for jobs.
            return await self._execute((str(self.binary), "--version"), Path(work), limits)

    async def run(
        self, argv: Sequence[str], *, cwd: Path, limits: CliLimits
    ) -> CliResult | ScannerFailure:
        args = tuple(argv)
        try:
            valid = (
                cwd != self.workspace
                and cwd.is_relative_to(self.workspace)
                and await asyncio.to_thread(cwd.resolve, strict=True) == cwd
                and self._approved(args, cwd, limits)
            )
        except OSError, ValueError:
            valid = False
        if not valid:
            return ScannerFailure(category="permanent", code="invalid_input")
        return await self._execute(args, cwd, limits)

    async def _execute(
        self, args: tuple[str, ...], cwd: Path, limits: CliLimits
    ) -> CliResult | ScannerFailure:
        try:
            for name in REQUIRED[self.mode]:
                check_database_age(self.bundle.entry(name), self.max_age, datetime.now(UTC))
            with TemporaryDirectory(dir=self.scratch_root) as tmp:
                scratch = Path(tmp)
                inventory = args[-1] == "cyclonedx-json=inventory.json"
                config = RUNTIME / ("grype.json" if self.mode == "sbom" else "trivy.yaml")
                env = {"HOME": tmp, "TMPDIR": tmp, "XDG_CACHE_HOME": tmp}
                if inventory:
                    env["GRYPE_DB_CACHE_DIR"] = str(self.cache)
                    args = (
                        args[0],
                        "--config",
                        str(config),
                        *args[3:-1],
                        f"cyclonedx-json={scratch}/inventory.json",
                    )
                output = await cli.run_cli(
                    (
                        str(self.launcher),
                        tmp,
                        str(self.cache),
                        str(config),
                        str(self.forbidden_file),
                        str(max(1, limits.max_stdout_bytes)),
                        *args,
                    ),
                    cwd=cwd,
                    env=env,
                    limits=cli.CliLimits(**limits.model_dump()),
                )
                if output.exit_code == -signal.SIGXFSZ:
                    return ScannerFailure(category="permanent", code="cli_output_limit")
                if output.exit_code == 125:
                    return ScannerFailure(category="permanent", code="cli_unavailable")
                if output.exit_code == 0 and inventory:
                    await asyncio.to_thread(
                        _collect_inventory, scratch, cwd, limits.max_stdout_bytes
                    )
                return CliResult(
                    exit_code=output.exit_code, stdout=output.stdout, stderr=output.stderr
                )
        except DatabaseError:
            return ScannerFailure(category="permanent", code="database_unavailable")
        except cli.CliOutputLimitError, InputLimitError:
            return ScannerFailure(category="permanent", code="cli_output_limit")
        except cli.CliTimeoutError:
            return ScannerFailure(category="temporary", code="cli_timeout")
        except ValueError:
            return ScannerFailure(category="permanent", code="invalid_report")
        except OSError:
            return ScannerFailure(category="permanent", code="cli_unavailable")
