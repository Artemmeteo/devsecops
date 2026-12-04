import asyncio
from dataclasses import dataclass
from math import ceil
from pathlib import Path
from tempfile import TemporaryDirectory

from pydantic import Field, field_validator

from supply_chain_analyzer.application.ports.scanning import CliLimits, CliRunner
from supply_chain_analyzer.local_files import InputLimitError, read_bounded_file
from supply_chain_analyzer.lockfiles import LockfileInput, select_lockfiles
from supply_chain_analyzer.models import (
    CoverageReason,
    Outcome,
    PackageVulnerability,
    ScanCoverage,
    ScannerFailure,
    ScanReport,
    _Model,
)
from supply_chain_analyzer.runtime_files import RUNTIME
from supply_chain_analyzer.trivy_output import (
    InvalidTrivyReportError,
    normalize_trivy_vulnerabilities,
    parse_trivy_report,
)


class TrivyFsSettings(_Model):
    executable: Path = Field(repr=False)
    cache_dir: Path = Field(repr=False)
    staging_root: Path = Field(repr=False)
    limits: CliLimits
    max_input_bytes: int = Field(default=16 * 1024**2, gt=0)

    @field_validator("executable", "cache_dir", "staging_root")
    @classmethod
    def validate_path(cls, path: Path) -> Path:
        if not path.is_absolute() or "\0" in str(path):
            raise ValueError("trivy_absolute_path_required")
        return path


def _stage_lockfile(root: Path, cwd: Path, lockfile: LockfileInput, budget: int) -> None:
    for path in lockfile.materialization_paths:
        contents = read_bounded_file(root, Path(path), budget)
        budget -= len(contents)
        (cwd / path).write_bytes(contents)


def _has_parse_diagnostic(stderr: bytes) -> bool:
    for line in stderr.splitlines():
        _, _, rest = line.partition(b"\t")
        level, _, message = rest.partition(b"\t")
        if level in {b"ERROR", b"FATAL"} or (
            level == b"WARN" and b"failed to parse" in message.lower()
        ):
            return True
    return False


@dataclass(frozen=True)
class _Observation:
    findings: tuple[PackageVulnerability, ...] = ()
    reason: CoverageReason | None = None


def _inspect_report(stdout: bytes, stderr: bytes, lockfile: LockfileInput) -> _Observation:
    report = parse_trivy_report(stdout)
    if report.artifact_type != "filesystem" or report.engine is None:
        raise InvalidTrivyReportError("invalid_report")
    rows = [
        row
        for row in report.results or ()
        if row.target == lockfile.path
        and row.category == "lang-pkgs"
        and row.package_type == lockfile.package_type
    ]
    if len(rows) != 1:
        return _Observation(reason="unconfirmed_unit")
    (row,) = rows
    findings = normalize_trivy_vulnerabilities(row, known_lockfiles={lockfile.path})
    inventory = {(package.name, package.installed_version) for package in row.packages or ()}
    if (
        row.packages is None
        or any((item.package_name, item.installed_version) not in inventory for item in findings)
        or _has_parse_diagnostic(stderr)
    ):
        return _Observation(findings=findings, reason="unconfirmed_unit")
    return _Observation(findings=findings)


def trivy_fs_arguments(executable: Path, cache_dir: Path, limits: CliLimits) -> tuple[str, ...]:
    return (
        str(executable),
        "fs",
        "--config",
        str(RUNTIME / "trivy.yaml"),
        "--ignorefile",
        "",
        "--ignore-policy",
        "",
        "--scanners",
        "vuln",
        "--pkg-types",
        "library",
        "--format",
        "json",
        "--list-all-pkgs",
        "--include-dev-deps=true",
        "--offline-scan",
        "--skip-db-update",
        "--skip-java-db-update",
        "--skip-vex-repo-update",
        "--skip-check-update",
        "--skip-version-check",
        "--disable-telemetry",
        "--cache-dir",
        str(cache_dir),
        "--cache-backend",
        "memory",
        "--exit-code",
        "0",
        "--parallel",
        "1",
        "--timeout",
        f"{ceil(limits.timeout_seconds) + 1}s",
        ".",
    )


class TrivyLockfileScanner:
    def __init__(self, runner: CliRunner, settings: TrivyFsSettings) -> None:
        self._runner = runner
        self._settings = settings

    async def scan(self, root: Path, lockfiles: tuple[Path, ...]) -> ScanReport | ScannerFailure:
        if not root.is_absolute():
            return ScannerFailure(category="permanent", code="invalid_input")
        try:
            paths = tuple(
                path.relative_to(root) if path.is_absolute() else path for path in lockfiles
            )
            selection = select_lockfiles(path.as_posix() for path in paths)
        except ValueError:
            return ScannerFailure(category="permanent", code="invalid_input")
        if not selection:
            return ScanReport(
                outcome="skipped",
                coverage=ScanCoverage(
                    unit="lockfile",
                    expected=0,
                    checked=0,
                    skipped=0,
                    failed=0,
                    reason_codes=("no_targets",),
                ),
            )

        checked = skipped = failed = 0
        reasons: set[CoverageReason] = set()
        findings: list[PackageVulnerability] = []
        tool_failure: ScannerFailure | None = None
        for lockfile in selection:
            if lockfile.reason_code is not None:
                skipped += 1
                reasons.add(lockfile.reason_code)
                continue
            observation = await self._scan_lockfile(root, lockfile)
            if isinstance(observation, ScannerFailure):
                failed += 1
                reasons.add(observation.code)
                tool_failure = tool_failure or observation
                continue
            findings.extend(observation.findings)
            if observation.reason is None:
                checked += 1
            else:
                reasons.add(observation.reason)
                if observation.reason == "input_limit":
                    skipped += 1
                else:
                    failed += 1

        if not (checked or findings) and tool_failure is not None:
            return tool_failure
        outcome: Outcome
        if checked == len(selection):
            outcome = "completed"
        elif checked or findings:
            outcome = "partial"
        elif failed:
            outcome = "failed"
        else:
            outcome = "skipped"
        return ScanReport(
            outcome=outcome,
            coverage=ScanCoverage(
                unit="lockfile",
                expected=len(selection),
                checked=checked,
                skipped=skipped,
                failed=failed,
                reason_codes=tuple(sorted(reasons)),
            ),
            findings=tuple(findings),
        )

    async def _scan_lockfile(
        self, root: Path, lockfile: LockfileInput
    ) -> _Observation | ScannerFailure:
        try:
            with TemporaryDirectory(
                prefix="trivy-fs-", dir=self._settings.staging_root
            ) as directory:
                cwd = Path(directory)
                (cwd / Path(lockfile.path).parent).mkdir(parents=True, exist_ok=True)
                try:
                    await asyncio.to_thread(
                        _stage_lockfile, root, cwd, lockfile, self._settings.max_input_bytes
                    )
                except InputLimitError:
                    return _Observation(reason="input_limit")
                except OSError, ValueError:
                    return _Observation(reason="invalid_input")
                return await self._run(cwd, lockfile)
        except TimeoutError:
            return ScannerFailure(category="temporary", code="cli_timeout")
        except OSError:
            return ScannerFailure(category="temporary", code="cli_unavailable")

    async def _run(self, cwd: Path, lockfile: LockfileInput) -> _Observation | ScannerFailure:
        settings = self._settings
        limits = settings.limits
        output = await self._runner.run(
            trivy_fs_arguments(settings.executable, settings.cache_dir, limits),
            cwd=cwd,
            limits=limits,
        )
        if isinstance(output, ScannerFailure):
            return output
        if (
            len(output.stdout) > limits.max_stdout_bytes
            or len(output.stderr) > limits.max_stderr_bytes
        ):
            return ScannerFailure(category="permanent", code="cli_output_limit")
        if output.exit_code != 0:
            return ScannerFailure(category="temporary", code="cli_exit")
        try:
            return _inspect_report(output.stdout, output.stderr, lockfile)
        except InvalidTrivyReportError:
            return ScannerFailure(category="permanent", code="invalid_report")
