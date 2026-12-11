import asyncio
import os
from dataclasses import dataclass
from pathlib import Path

from code_analyzer.application.ports.scanning import CliLimits, CliRunner
from code_analyzer.bundle import SemgrepRuleBundle
from code_analyzer.models import NormalizedSemgrepOutput
from code_analyzer.scope import SemgrepSourceInventory
from code_analyzer.semgrep_output import normalize_semgrep_output, parse_semgrep_output


def _environment(runtime: Path) -> dict[str, str]:
    env = {
        "HOME": str(runtime),
        "TMPDIR": str(runtime),
        "PATH": os.defpath,
        "PYTHONSAFEPATH": "1",
        "SEMGREP_SETTINGS_FILE": str(runtime / "settings.yml"),
        "SEMGREP_LOG_FILE": os.devnull,
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "SEMGREP_SEND_METRICS": "off",
    }
    # The macOS CE binary needs a CA file even for an offline local scan.
    if Path("/etc/ssl/cert.pem").is_file():
        env["SSL_CERT_FILE"] = "/etc/ssl/cert.pem"
    return env


@dataclass(frozen=True)
class SemgrepCliScanner:
    runner: CliRunner
    cli_path: Path
    bundle: SemgrepRuleBundle
    cli_limits: CliLimits

    def __post_init__(self) -> None:
        if not self.cli_path.is_absolute():
            raise ValueError("cli_absolute_executable_required")

    async def verify_version(self, runtime: Path) -> None:
        version = await self.runner.run(
            [str(self.cli_path), "--version"],
            cwd=runtime,
            env=_environment(runtime),
            limits=self.cli_limits,
        )
        expected = self.bundle.ref.semgrep_ce_version.encode("ascii")
        if version.exit_code != 0 or version.stdout.strip() != expected:
            raise ValueError("semgrep_version_mismatch")

    async def scan(
        self,
        tree_root: Path,
        runtime: Path,
        inventory: SemgrepSourceInventory,
        *,
        max_target_bytes: int,
    ) -> NormalizedSemgrepOutput:
        configs = [arg for path in self.bundle.configs for arg in ("--config", str(path))]
        raw = await self.runner.run(
            [
                str(self.cli_path),
                "scan",
                "--oss-only",
                "--json",
                "--strict",
                "--verbose",
                "--metrics=off",
                "--disable-version-check",
                "--no-rewrite-rule-ids",
                "--disable-nosem",
                "--no-git-ignore",
                "--x-ignore-semgrepignore-files",
                "--project-root",
                ".",
                "--jobs=1",
                "--max-memory=512",
                "--max-target-bytes",
                str(max_target_bytes),
                *configs,
                ".",
            ],
            cwd=tree_root,
            env=_environment(runtime),
            limits=self.cli_limits,
        )

        def normalize() -> NormalizedSemgrepOutput:
            return normalize_semgrep_output(
                parse_semgrep_output(raw.stdout),
                raw.exit_code,
                inventory,
                self.bundle.rule_ids,
                rule_texts=self.bundle.rule_texts,
            )

        return await asyncio.to_thread(normalize)
