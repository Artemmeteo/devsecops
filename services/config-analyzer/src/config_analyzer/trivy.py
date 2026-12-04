import json
import re
from math import ceil
from pathlib import Path
from tempfile import TemporaryDirectory

from pydantic import Field, field_validator

from config_analyzer.models import ConfigScanPlan, ConfigScanResult, _Model
from config_analyzer.ports import ConfigCliError, ConfigCliLimits, ConfigCliRunner
from config_analyzer.trivy_output import (
    InvalidTrivyReportError,
    failed_trivy_scan,
    normalize_trivy_report,
    parse_trivy_report,
    unscanned_trivy_plan,
)

_PATH_FIELD = re.compile(rb'^(?:module="[^"]*" )?(file_path|loc)=("(?:[^"\\]|\\.)*")')
_SOURCE_RANGE = re.compile(r":[0-9]+(?:-[0-9]+)?$")
_PARSE_ERRORS = {
    b"[dockerfile scanner] Failed to parse file",
    b"[terraform parser] Error parsing file",
    b"[terraform evaluator] Failed to load module. Maybe try 'terraform init'?",
}


class TrivyConfigSettings(_Model):
    executable: Path
    limits: ConfigCliLimits = Field(default_factory=ConfigCliLimits)

    @field_validator("executable")
    @classmethod
    def validate_executable(cls, path: Path) -> Path:
        if not path.is_absolute() or "\0" in str(path):
            raise ValueError("trivy_absolute_executable_required")
        return path


def _diagnostic_paths(stderr: bytes) -> set[str | None]:
    paths: set[str | None] = set()
    for line in stderr.split(b"\n"):
        columns = line.split(b"\t", 3)
        if len(columns) < 3 or columns[1] != b"ERROR":
            continue
        message = columns[2]
        if message == b"[misconfig] Falling back to embedded checks":
            continue
        match = (
            _PATH_FIELD.match(columns[3])
            if message in _PARSE_ERRORS and len(columns) == 4
            else None
        )
        if match is None:
            paths.add(None)
            continue
        try:
            path = json.loads(match[2])
        except ValueError:
            paths.add(None)
            continue
        if match[1] == b"loc":
            path = _SOURCE_RANGE.sub("", path)
        paths.add(path)
    return paths


class TrivyConfigScanner:
    def __init__(self, runner: ConfigCliRunner, settings: TrivyConfigSettings) -> None:
        self._runner = runner
        self._settings = settings

    async def scan(self, tree: Path, plan: ConfigScanPlan) -> ConfigScanResult:
        """Analyze a verified materialization with paths relative to its project root."""
        if not tree.is_absolute():
            raise ValueError("trivy_absolute_tree_required")
        if not plan.targets:
            return unscanned_trivy_plan(plan)
        limits = self._settings.limits
        try:
            with TemporaryDirectory(prefix="config-analyzer-") as directory:
                work = Path(directory)
                home, cache, tmp = work / "home", work / "cache", work / "tmp"
                for path in (home, cache, tmp):
                    path.mkdir(mode=0o700)
                config, ignore = work / "trivy.yaml", work / "ignore"
                config.write_bytes(b"{}\n")
                ignore.write_bytes(b"")
                argv = (
                    str(self._settings.executable),
                    "config",
                    "--config",
                    str(config),
                    "--ignorefile",
                    str(ignore),
                    "--ignore-policy",
                    "",
                    "--format",
                    "json",
                    "--cache-dir",
                    str(cache),
                    "--misconfig-scanners",
                    "dockerfile,kubernetes,terraform",
                    "--skip-check-update",
                    "--skip-version-check",
                    "--disable-telemetry",
                    "--exit-code",
                    "0",
                    "--timeout",
                    f"{ceil(limits.timeout_seconds) + 1}s",
                    ".",
                )
                output = await self._runner.run(
                    argv, cwd=tree, env={"HOME": str(home), "TMPDIR": str(tmp)}, limits=limits
                )
        except ConfigCliError as exc:
            return failed_trivy_scan(plan, exc.reason)
        except OSError:
            return failed_trivy_scan(plan, "cli_unavailable")

        if (
            len(output.stdout) > limits.max_stdout_bytes
            or len(output.stderr) > limits.max_stderr_bytes
        ):
            return failed_trivy_scan(plan, "cli_output_limit")
        if output.exit_code != 0:
            return normalize_trivy_report(output.exit_code, None, plan)
        try:
            report = parse_trivy_report(output.stdout)
        except InvalidTrivyReportError:
            return normalize_trivy_report(output.exit_code, None, plan)

        result = normalize_trivy_report(
            output.exit_code, report, plan, diagnostic_paths=_diagnostic_paths(output.stderr)
        )
        if result.outcome in {"completed", "partial"}:
            coverage = result.coverage.model_copy(
                update={"limitations": ("inline_suppressions_unobservable",)}
            )
            return ConfigScanResult(outcome="partial", coverage=coverage, findings=result.findings)
        return result
