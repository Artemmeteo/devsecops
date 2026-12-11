import asyncio
from collections.abc import Mapping, Sequence
from hashlib import file_digest
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid5

from config_analyzer.models import ConfigScanLimits, ConfigScanResult, ConfigSourceFile
from config_analyzer.ports import ConfigCliError, ConfigCliLimits, ConfigCliResult
from config_analyzer.scope import ScanBudgetExceededError, build_scan_plan, refine_scan_plan
from config_analyzer.trivy import TrivyConfigScanner

from agenticsec.application.ports.project_scan import TransientAnalysisError, VerifiedSnapshot
from agenticsec.infrastructure.analyzers.cli import (
    CliLimits,
    CliOutputLimitError,
    CliTimeoutError,
    run_cli,
)
from agenticsec.infrastructure.analyzers.workspace import (
    WorkspaceError,
    WorkspaceLimits,
    materialize_source_tree,
)
from agenticsec.project_inputs.models import Digest
from agenticsec.project_inputs.store import SnapshotIntegrityError
from agenticsec.project_runs.jobs import AnalyzerJob, CheckKind, WorkerPool
from agenticsec.project_runs.models import RunModel
from agenticsec.project_runs.results import (
    AnalyzerResult,
    ComponentVersion,
    Coverage,
    FileLocation,
    Finding,
    FindingContext,
    failed_result,
)
from agenticsec.project_runs.targets import SourceTreeTarget, target_id
from agenticsec.project_runs.trivy_profile import TRIVY_CONFIG_KEY, TRIVY_VERSION


class TrivyRelease(RunModel):
    """Trusted metadata from the verified release manifest for the deployed architecture."""

    version: Literal["0.77.0"] = TRIVY_VERSION
    binary_sha256: Digest

    @property
    def provenance(self) -> tuple[ComponentVersion, ...]:
        return (
            ComponentVersion(
                kind="tool", name="trivy", version=self.version, sha256=self.binary_sha256
            ),
            ComponentVersion(kind="rules", name="trivy-embedded-checks", version=self.version),
        )


def _binary_sha256(path: Path) -> str:
    if not path.is_file():
        raise FileNotFoundError("trivy_binary_missing")
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


class TrivyBinaryDigestError(ValueError):
    """The executable does not match the pinned release."""


class TrivyCliRunner:
    """Confine the verified static Linux executable, then delegate process ownership to run_cli."""

    def __init__(self, release: TrivyRelease, *, sandbox_executable: Path) -> None:
        if not sandbox_executable.is_absolute():
            raise ValueError("trivy_absolute_sandbox_required")
        self._release = release
        self._sandbox_executable = sandbox_executable

    async def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        limits: ConfigCliLimits,
    ) -> ConfigCliResult:
        if not argv:
            raise ValueError("trivy_command_required")
        binary = Path(argv[0])
        scratch = Path(env["HOME"]).parent
        if (
            not binary.is_absolute()
            or not cwd.is_absolute()
            or not scratch.is_absolute()
            or env != {"HOME": str(scratch / "home"), "TMPDIR": str(scratch / "tmp")}
            or scratch.is_relative_to(cwd)
            or cwd.is_relative_to(scratch)
        ):
            raise ValueError("invalid_trivy_sandbox_inputs")
        try:
            digest = await asyncio.to_thread(_binary_sha256, binary)
        except OSError:
            raise ConfigCliError("cli_unavailable") from None
        if digest != self._release.binary_sha256:
            raise TrivyBinaryDigestError("trivy_binary_digest_mismatch")

        sandbox_argv = (str(self._sandbox_executable), str(scratch), *argv)
        try:
            result = await run_cli(
                sandbox_argv,
                cwd=cwd,
                env=env,
                limits=CliLimits(
                    timeout_seconds=limits.timeout_seconds,
                    max_stdout_bytes=limits.max_stdout_bytes,
                    max_stderr_bytes=limits.max_stderr_bytes,
                ),
            )
        except CliTimeoutError:
            raise ConfigCliError("cli_timeout") from None
        except CliOutputLimitError:
            raise ConfigCliError("cli_output_limit") from None
        except OSError:
            raise ConfigCliError("cli_unavailable") from None
        return ConfigCliResult(
            exit_code=result.exit_code, stdout=result.stdout, stderr=result.stderr
        )


class TrivyConfigAnalyzer:
    def __init__(
        self,
        scanner: TrivyConfigScanner,
        *,
        staging_root: Path,
        limits: ConfigScanLimits,
        release: TrivyRelease,
    ) -> None:
        if not staging_root.is_absolute():
            raise ValueError("trivy_absolute_staging_root_required")
        self._scanner = scanner
        self._staging_root = staging_root
        self._limits = limits
        self._workspace_limits = WorkspaceLimits(
            max_files=limits.max_files,
            max_file_bytes=limits.max_file_bytes,
            max_total_bytes=limits.max_total_bytes,
        )
        self._release = release

    async def analyze(
        self,
        job: AnalyzerJob,
        snapshot: VerifiedSnapshot,
        *,
        attempt_id: UUID,
        result_id: UUID,
    ) -> AnalyzerResult:
        target = job.target
        if (
            not isinstance(target, SourceTreeTarget)
            or job.target_id != target_id(target)
            or job.check_kind != CheckKind.misconfiguration
            or job.worker_pool != WorkerPool.config
            or job.analyzer_key != TRIVY_CONFIG_KEY
            or job.rules is not None
        ):
            raise ValueError("unsupported_trivy_config_job")
        manifest = snapshot.manifest
        if manifest.project_id != job.project_id or manifest.snapshot_id != job.snapshot_id:
            raise ValueError("trivy_snapshot_mismatch")

        try:
            plan = build_scan_plan(
                (ConfigSourceFile(path=f.path, size=f.blob.size) for f in manifest.files),
                target.root,
                self._limits,
            )
        except ScanBudgetExceededError:
            return failed_result(job, attempt_id, result_id, "scan_budget_exceeded")

        try:
            async with materialize_source_tree(
                snapshot,
                target,
                staging_root=self._staging_root,
                limits=self._workspace_limits,
                selected_paths=plan.materialization_paths,
            ) as tree:
                contents = await tree.read_contents()
                refined = await asyncio.to_thread(refine_scan_plan, plan, contents)
                del contents
                result = await self._scanner.scan(tree.root, refined)
        except SnapshotIntegrityError:
            return failed_result(job, attempt_id, result_id, "snapshot_integrity_error")
        except WorkspaceError:
            return failed_result(job, attempt_id, result_id, "workspace_invalid")
        except TimeoutError:
            raise TimeoutError("trivy_workspace_timeout") from None
        except OSError:
            raise TransientAnalysisError("trivy_workspace_unavailable") from None

        reasons = result.coverage.reason_codes
        if "cli_timeout" in reasons:
            raise TimeoutError("cli_timeout")
        if "cli_unavailable" in reasons:
            raise TransientAnalysisError("cli_unavailable")
        return self._project_result(job, attempt_id, result_id, result)

    def _project_result(
        self, job: AnalyzerJob, attempt_id: UUID, result_id: UUID, result: ConfigScanResult
    ) -> AnalyzerResult:
        reported = result.coverage
        coverage = Coverage(
            unit="file",
            expected=reported.expected,
            checked=reported.checked,
            skipped=reported.skipped,
            failed=reported.failed,
            reason_codes=reported.reason_codes,
            limitations=reported.limitations,
        )
        reason = None
        if result.outcome == "partial" and coverage.has_full_counts:
            reason = "inline_suppressions_unobservable"
        elif result.outcome != "completed":
            reason = next(iter(coverage.reason_codes or coverage.limitations), None)
        return AnalyzerResult(
            run_id=job.run_id,
            execution_id=job.execution_id,
            attempt_id=attempt_id,
            result_id=result_id,
            snapshot_id=job.snapshot_id,
            analyzer_key=job.analyzer_key,
            target=job.target,
            target_id=job.target_id,
            outcome=result.outcome,
            reason_code=reason,
            findings=tuple(
                Finding(
                    finding_id=uuid5(result_id, str(index)),
                    rule_id=finding.rule_id,
                    severity=finding.severity,
                    location=FileLocation(
                        path=finding.path, start_line=finding.start_line, end_line=finding.end_line
                    ),
                    context=FindingContext(
                        origin="scanner_rule",
                        title=finding.title,
                        description=finding.description,
                        remediation=finding.remediation,
                    )
                    if any((finding.title, finding.description, finding.remediation))
                    else None,
                )
                for index, finding in enumerate(result.findings)
            ),
            coverage=coverage,
            provenance=self._release.provenance,
        )
