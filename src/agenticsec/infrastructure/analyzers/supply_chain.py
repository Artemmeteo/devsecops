from abc import ABC, abstractmethod
from pathlib import Path
from typing import ClassVar
from uuid import UUID, uuid5

from pydantic import ValidationError
from supply_chain_analyzer.application.ports.scanning import (
    ImageScanner,
    LockfileScanner,
    SbomScanner,
    VerifiedImageFetcher,
)
from supply_chain_analyzer.lockfiles import select_lockfiles
from supply_chain_analyzer.models import PackageVulnerability, ScannerFailure, ScanReport
from supply_chain_analyzer.registry import ImageFetchError, Platform, RegistryImageRequest

from agenticsec.application.ports.project_scan import TransientAnalysisError, VerifiedSnapshot
from agenticsec.infrastructure.analyzers.workspace import (
    WorkspaceError,
    WorkspaceLimits,
    materialize_sbom,
    materialize_source_tree,
)
from agenticsec.project_inputs.models import OciPlatform
from agenticsec.project_inputs.store import SnapshotIntegrityError
from agenticsec.project_runs.jobs import AnalyzerJob, CheckKind, WorkerPool
from agenticsec.project_runs.results import (
    AnalyzerResult,
    ComponentVersion,
    Coverage,
    Finding,
    FindingContext,
    PackageLocation,
    ScannedImage,
    VulnerabilityDetails,
    failed_result,
)
from agenticsec.project_runs.targets import OciImageTarget, SbomTarget, SourceTreeTarget, target_id

type _Scan = tuple[ScanReport | ScannerFailure, ScannedImage | None]


def _finding(item: PackageVulnerability, finding_id: UUID) -> Finding:
    details = VulnerabilityDetails(
        ecosystem=item.ecosystem,
        namespace=item.namespace,
        fixed_versions=item.fixed_versions,
        lockfile_path=item.lockfile_path,
        layer_digest=item.layer_digest,
    )
    return Finding(
        finding_id=finding_id,
        rule_id=item.vulnerability_id,
        severity="info" if item.severity == "negligible" else item.severity,
        location=PackageLocation(
            name=item.package_name, version=item.installed_version, purl=item.purl
        ),
        vulnerability=details if any(details.model_dump().values()) else None,
        context=FindingContext(
            origin="scanner_advisory", title=item.title, description=item.description
        )
        if item.title or item.description
        else None,
    )


def _project(
    job: AnalyzerJob,
    attempt_id: UUID,
    result_id: UUID,
    scan: _Scan,
    provenance: tuple[ComponentVersion, ...],
) -> AnalyzerResult:
    report, image = scan
    if isinstance(report, ScannerFailure):
        if report.category == "temporary":
            if report.code == "cli_timeout":
                raise TimeoutError("cli_timeout")
            raise TransientAnalysisError(report.code)
        return failed_result(job, attempt_id, result_id, report.code).model_copy(
            update={"provenance": provenance}
        )
    coverage = report.coverage
    expected_unit = {"source_tree": "lockfile", "oci_image": "image", "sbom": "package"}[
        job.target.kind
    ]
    if coverage.unit != expected_unit:
        return failed_result(job, attempt_id, result_id, "invalid_report")
    return AnalyzerResult(
        run_id=job.run_id,
        execution_id=job.execution_id,
        snapshot_id=job.snapshot_id,
        analyzer_key=job.analyzer_key,
        attempt_id=attempt_id,
        result_id=result_id,
        target=job.target,
        target_id=job.target_id,
        outcome=report.outcome,
        reason_code=next(iter(coverage.reason_codes), None),
        findings=tuple(
            _finding(item, uuid5(result_id, str(index)))
            for index, item in enumerate(report.findings)
        ),
        coverage=Coverage(
            unit="file"
            if isinstance(job.target, SourceTreeTarget)
            else "image"
            if isinstance(job.target, OciImageTarget)
            else "component",
            expected=coverage.expected,
            checked=coverage.checked,
            skipped=coverage.skipped,
            failed=coverage.failed,
            reason_codes=coverage.reason_codes,
        ),
        scanned_image=image,
        provenance=provenance,
    )


class _TargetMismatchError(ValueError):
    """The job target is outside the verified manifest."""


class _SupplyChainAnalyzer(ABC):
    tools: ClassVar[frozenset[str]]
    pool: ClassVar[WorkerPool]

    def __init__(self, provenance: tuple[ComponentVersion, ...]) -> None:
        if (
            {c.name for c in provenance if c.kind == "tool"} != self.tools
            or not any(c.kind == "database" for c in provenance)
            or any(
                c.kind not in {"tool", "database"} or not c.sha256 or not c.version
                for c in provenance
            )
        ):
            raise ValueError("invalid_scanner_provenance")
        self._provenance = provenance

    @abstractmethod
    async def _scan(self, job: AnalyzerJob, snapshot: VerifiedSnapshot) -> _Scan: ...

    async def analyze(
        self, job: AnalyzerJob, snapshot: VerifiedSnapshot, *, attempt_id: UUID, result_id: UUID
    ) -> AnalyzerResult:
        if (
            job.target_id != target_id(job.target)
            or job.check_kind != CheckKind.vulnerabilities
            or job.worker_pool != self.pool
            or job.rules is not None
            or snapshot.manifest.project_id != job.project_id
            or snapshot.manifest.snapshot_id != job.snapshot_id
        ):
            return failed_result(job, attempt_id, result_id, "invalid_analysis_input")
        try:
            scan = await self._scan(job, snapshot)
        except SnapshotIntegrityError:
            return failed_result(job, attempt_id, result_id, "snapshot_integrity_error")
        except WorkspaceError:
            return failed_result(job, attempt_id, result_id, "workspace_invalid")
        except _TargetMismatchError:
            return failed_result(job, attempt_id, result_id, "target_mismatch")
        except ImageFetchError as exc:
            if exc.category == "temporary":
                if exc.code == "cli_timeout":
                    raise TimeoutError("cli_timeout") from None
                raise TransientAnalysisError("image_fetch_unavailable") from None
            return failed_result(job, attempt_id, result_id, "image_fetch_failed").model_copy(
                update={
                    "provenance": tuple(
                        c for c in self._provenance if c.kind == "tool" and c.name == "skopeo"
                    )
                }
            )
        except TimeoutError:
            raise TimeoutError("analysis_timeout") from None
        except OSError:
            raise TransientAnalysisError("workspace_unavailable") from None
        return _project(job, attempt_id, result_id, scan, self._provenance)


class LockfileAnalyzer(_SupplyChainAnalyzer):
    tools = frozenset({"trivy"})
    pool = WorkerPool.dependencies

    def __init__(
        self,
        scanner: LockfileScanner,
        *,
        staging_root: Path,
        limits: WorkspaceLimits,
        provenance: tuple[ComponentVersion, ...],
    ) -> None:
        super().__init__(provenance)
        if not staging_root.is_absolute():
            raise ValueError("absolute_staging_root_required")
        self._scanner = scanner
        self._staging_root = staging_root
        self._limits = limits

    async def _scan(self, job: AnalyzerJob, snapshot: VerifiedSnapshot) -> _Scan:
        target = job.target
        if not isinstance(target, SourceTreeTarget):
            raise _TargetMismatchError
        if target.root is not None and not any(
            f.path.startswith(target.root + "/") for f in snapshot.manifest.files
        ):
            raise _TargetMismatchError
        selected = select_lockfiles((f.path for f in snapshot.manifest.files), target.root)
        staged = {path for item in selected for path in item.materialization_paths}
        async with materialize_source_tree(
            snapshot,
            target,
            staging_root=self._staging_root,
            limits=self._limits,
            selected_paths=staged,
        ) as tree:
            paths = staged.union(item.path for item in selected)
            return await self._scanner.scan(tree.root, tuple(Path(p) for p in sorted(paths))), None


class SubmittedSbomAnalyzer(_SupplyChainAnalyzer):
    tools = frozenset({"grype"})
    pool = WorkerPool.dependencies

    def __init__(
        self, scanner: SbomScanner, *, staging_root: Path, provenance: tuple[ComponentVersion, ...]
    ) -> None:
        super().__init__(provenance)
        if not staging_root.is_absolute():
            raise ValueError("absolute_staging_root_required")
        self._scanner = scanner
        self._staging_root = staging_root

    async def _scan(self, job: AnalyzerJob, snapshot: VerifiedSnapshot) -> _Scan:
        target = job.target
        if isinstance(target, SbomTarget):
            for ref in snapshot.manifest.sboms:
                if ref.blob.sha256 == target.blob_sha256 and ref.media_type == target.media_type:
                    async with materialize_sbom(
                        snapshot, ref, staging_root=self._staging_root
                    ) as path:
                        return await self._scanner.scan(path, media_type=ref.media_type), None
        raise _TargetMismatchError


class OciImageAnalyzer(_SupplyChainAnalyzer):
    tools = frozenset({"trivy", "skopeo"})
    pool = WorkerPool.image

    def __init__(
        self,
        fetcher: VerifiedImageFetcher,
        scanner: ImageScanner,
        *,
        provenance: tuple[ComponentVersion, ...],
    ) -> None:
        super().__init__(provenance)
        self._fetcher = fetcher
        self._scanner = scanner

    async def _scan(self, job: AnalyzerJob, snapshot: VerifiedSnapshot) -> _Scan:
        target = job.target
        manifest = snapshot.manifest
        if (
            not isinstance(target, OciImageTarget)
            or manifest.image != target.image
            or (manifest.origin is not None and manifest.origin.image_platform != target.platform)
        ):
            raise _TargetMismatchError
        try:
            request = RegistryImageRequest(
                project_id=job.project_id,
                reference=target.image.reference,
                platform=Platform.model_validate(target.platform.model_dump()),
            )
        except ValidationError:
            raise _TargetMismatchError from None
        async with self._fetcher.fetch(request) as layout:
            image = ScannedImage(
                upstream_manifest_digest=layout.upstream_digest,
                local_manifest_digest=layout.local_digest,
                platform=OciPlatform.model_validate(layout.platform.model_dump()),
            )
            return await self._scanner.scan(layout), image
