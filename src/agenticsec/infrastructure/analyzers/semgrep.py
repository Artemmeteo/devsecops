import asyncio
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4

from code_analyzer.application.ports.scanning import SourceScanner
from code_analyzer.models import CoverageDetail, NormalizedSemgrepOutput, ReasonCount
from code_analyzer.scope import (
    ScopeError,
    SemgrepSourceInventory,
    SourceFile,
    SourceLimits,
    select_semgrep_sources,
)
from code_analyzer.semgrep_output import SemgrepOutputError, file_coverage_detail, inventory_skips

from agenticsec.application.ports.project_scan import TransientAnalysisError, VerifiedSnapshot
from agenticsec.infrastructure.analyzers.cli import CliOutputLimitError
from agenticsec.infrastructure.analyzers.workspace import (
    WorkspaceError,
    WorkspaceLimits,
    materialize_source_tree,
    temporary_workspace,
)
from agenticsec.project_inputs.models import Manifest
from agenticsec.project_inputs.store import SnapshotIntegrityError
from agenticsec.project_runs.jobs import AnalyzerJob, CheckKind, RuleBundleRef, WorkerPool
from agenticsec.project_runs.models import AnalyzerKey
from agenticsec.project_runs.results import (
    AnalyzerResult,
    ComponentVersion,
    Coverage,
    CoverageReason,
    FileCoverageDetail,
    FileLocation,
    Finding,
    FindingContext,
    LanguageFileCoverage,
)
from agenticsec.project_runs.targets import SourceTreeTarget


def _coverage_reasons(reasons: Mapping[str, ReasonCount]) -> dict[str, CoverageReason]:
    return {
        code: CoverageReason(count=reason.count, sample_paths=reason.sample_paths)
        for code, reason in reasons.items()
    }


def _coverage_detail(detail: CoverageDetail) -> FileCoverageDetail:
    return FileCoverageDetail(
        languages={
            language: LanguageFileCoverage(
                expected=row.expected,
                checked=row.checked,
                skipped=row.skipped,
                failed=row.failed,
                reasons=_coverage_reasons(row.reasons),
            )
            for language, row in detail.languages.items()
        },
        policy_exclusions=_coverage_reasons(detail.policy_exclusions),
    )


@dataclass(frozen=True)
class SemgrepAnalyzer:
    scanner: SourceScanner
    staging_root: Path
    workspace_limits: WorkspaceLimits
    analyzer_key: AnalyzerKey
    rules: RuleBundleRef
    languages: frozenset[str]
    semgrep_ce_version: str

    def _select_inventory(
        self, manifest: Manifest, target: SourceTreeTarget
    ) -> SemgrepSourceInventory:
        return select_semgrep_sources(
            [SourceFile(path=file.path, size=file.blob.size) for file in manifest.files],
            target.root,
            self.languages,
            SourceLimits.model_validate(self.workspace_limits.model_dump()),
        )

    async def _scan(
        self,
        snapshot: VerifiedSnapshot,
        target: SourceTreeTarget,
        inventory: SemgrepSourceInventory,
    ) -> NormalizedSemgrepOutput:
        async with (
            temporary_workspace(self.staging_root) as runtime,
            materialize_source_tree(
                snapshot,
                target,
                staging_root=runtime,
                limits=self.workspace_limits,
                selected_paths=inventory.selected_paths,
            ) as tree,
        ):
            return await self.scanner.scan(
                tree.root, runtime, inventory, max_target_bytes=self.workspace_limits.max_file_bytes
            )

    async def analyze(
        self, job: AnalyzerJob, snapshot: VerifiedSnapshot, *, attempt_id: UUID, result_id: UUID
    ) -> AnalyzerResult:
        if (
            job.analyzer_key != self.analyzer_key
            or job.worker_pool != WorkerPool.code
            or job.check_kind != CheckKind.sast
            or not isinstance(job.target, SourceTreeTarget)
            or job.rules != self.rules
        ):
            raise ValueError("unsupported_semgrep_job")
        deadline = asyncio.get_running_loop().time() + job.timeout_seconds
        async with asyncio.timeout_at(deadline):
            result = await self._analyze(job, snapshot, job.target, attempt_id, result_id)
        if asyncio.get_running_loop().time() >= deadline:
            raise TimeoutError("semgrep_timeout")
        return result

    async def _analyze(
        self,
        job: AnalyzerJob,
        snapshot: VerifiedSnapshot,
        target: SourceTreeTarget,
        attempt_id: UUID,
        result_id: UUID,
    ) -> AnalyzerResult:
        manifest = snapshot.manifest
        if (
            manifest.project_id != job.project_id
            or await asyncio.to_thread(lambda: manifest.snapshot_id) != job.snapshot_id
        ):
            raise ValueError("semgrep_snapshot_mismatch")

        def result(
            outcome: Literal["completed", "partial", "skipped", "failed"],
            coverage: Coverage,
            reason: str | None = None,
            findings: tuple[Finding, ...] = (),
            detail: FileCoverageDetail | None = None,
        ) -> AnalyzerResult:
            ref = self.rules
            return AnalyzerResult(
                run_id=job.run_id,
                execution_id=job.execution_id,
                attempt_id=attempt_id,
                result_id=result_id,
                snapshot_id=job.snapshot_id,
                analyzer_key=job.analyzer_key,
                target=target,
                target_id=job.target_id,
                outcome=outcome,
                reason_code=reason,
                coverage=coverage,
                coverage_detail=detail,
                findings=findings,
                provenance=(
                    ComponentVersion(kind="tool", name="semgrep", version=self.semgrep_ce_version),
                    ComponentVersion(
                        kind="rules", name=ref.bundle_id, version=ref.version, sha256=ref.sha256
                    ),
                ),
            )

        try:
            inventory = await asyncio.to_thread(self._select_inventory, manifest, target)
        except ScopeError as exc:
            code = str(exc)
            return result(
                "failed",
                Coverage(
                    unit="file", expected=None, checked=0, failed=0, skipped=0, reason_codes=(code,)
                ),
                code,
            )

        reasons = {
            f.disposition
            for f in inventory.files
            if f.disposition in {"no_rules", "file_too_large"}
        }
        selected_count = len(inventory.selected_paths)
        if not selected_count:
            detail = _coverage_detail(file_coverage_detail(inventory, inventory_skips(inventory)))
            coverage = Coverage(
                unit="file",
                expected=inventory.expected,
                checked=0,
                failed=0,
                skipped=inventory.expected,
                reason_codes=tuple(sorted(reasons)),
            )
            if "file_too_large" in reasons:
                return result("partial", coverage, "file_too_large", detail=detail)
            return result(
                "skipped", coverage, "no_rules" if reasons else "no_matching_files", detail=detail
            )

        try:
            normalized = await self._scan(snapshot, target, inventory)
        except (CliOutputLimitError, SemgrepOutputError, WorkspaceError) as exc:
            code = str(exc)
        except SnapshotIntegrityError:
            code = "snapshot_integrity_error"
        except TimeoutError:
            raise TimeoutError("semgrep_timeout") from None
        except OSError, TransientAnalysisError:
            raise TransientAnalysisError("semgrep_unavailable") from None
        else:
            findings = tuple(
                Finding(
                    finding_id=uuid4(),
                    rule_id=f.rule_id,
                    severity=f.severity,
                    location=FileLocation(
                        path=f.path, start_line=f.start_line, end_line=f.end_line
                    ),
                    context=FindingContext(
                        origin="rule_bundle", title=f.title, description=f.description
                    )
                    if f.title or f.description
                    else None,
                )
                for f in normalized.findings
            )
            scan = normalized.coverage
            coverage = Coverage(
                unit=scan.unit,
                expected=scan.expected,
                checked=scan.checked,
                skipped=scan.skipped,
                failed=scan.failed,
                reason_codes=scan.reason_codes,
            )
            reason = None if coverage.is_complete else "incomplete_semgrep_coverage"
            return result(
                normalized.outcome,
                coverage,
                reason,
                findings,
                _coverage_detail(normalized.coverage_detail),
            )

        coverage = Coverage(
            unit="file",
            expected=inventory.expected,
            checked=0,
            failed=selected_count,
            skipped=inventory.expected - selected_count,
            reason_codes=tuple(sorted({*reasons, code})),
        )
        return result("failed", coverage, code)
