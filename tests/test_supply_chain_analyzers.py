import asyncio
from contextlib import asynccontextmanager
from hashlib import sha256
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4, uuid5

import pytest
from supply_chain_analyzer.models import (
    PackageVulnerability,
    ScanCoverage,
    ScannerFailure,
    ScanReport,
)
from supply_chain_analyzer.oci_layout import VerifiedLayout
from supply_chain_analyzer.registry import Platform
from supply_chain_analyzer.skopeo import ImageFetchError

from agenticsec.application.ports.project_scan import TransientAnalysisError
from agenticsec.infrastructure.analyzers.supply_chain import (
    LockfileAnalyzer,
    OciImageAnalyzer,
    SubmittedSbomAnalyzer,
)
from agenticsec.infrastructure.analyzers.workspace import WorkspaceLimits
from agenticsec.project_inputs.models import (
    BlobRef,
    Manifest,
    OciImageRef,
    OciImageSubject,
    OciPlatform,
    SbomBinding,
    SbomRef,
    SnapshotOrigin,
    SourceFileRef,
)
from agenticsec.project_runs.jobs import AnalyzerJob, CheckKind, WorkerPool
from agenticsec.project_runs.results import ComponentVersion, FindingContext, PackageLocation
from agenticsec.project_runs.targets import OciImageTarget, SbomTarget, SourceTreeTarget, target_id


def components(*tools):
    return tuple(
        ComponentVersion(kind=kind, name=name, version="1", sha256="e" * 64)
        for kind, name in [*(("tool", name) for name in tools), ("database", "vulndb")]
    )


def blob(data):
    return BlobRef(size=len(data), sha256=sha256(data).hexdigest())


class Snapshot:
    def __init__(self):
        files = ("a/poetry.lock", "a/pyproject.toml", "a/yarn.lock", "aa/uv.lock", "a/main.py")
        self.raw = {blob(p.encode()): p.encode() for p in files}
        ref = SbomRef(media_type="application/spdx+json", blob=blob(b"document"))
        self.raw[ref.blob] = b"document"
        image = OciImageRef(reference="registry.example/team/app@sha256:" + "a" * 64)
        self.manifest = Manifest(
            version=2,
            project_id="p",
            revision="a" * 40,
            files=tuple(SourceFileRef(path=p, blob=blob(p.encode())) for p in files),
            sboms=(ref,),
            image=image,
            origin=SnapshotOrigin(
                repository_id="r",
                image_platform=OciPlatform(os="linux", architecture="arm64"),
                sbom_bindings=(
                    SbomBinding(
                        media_type=ref.media_type,
                        blob_sha256=ref.blob.sha256,
                        subject=OciImageSubject(image=image),
                    ),
                ),
            ),
        )
        self.read_blob = AsyncMock(side_effect=self.raw.__getitem__)


def job_for(snapshot, target):
    return AnalyzerJob(
        project_id="p",
        run_id=uuid4(),
        execution_id=uuid4(),
        snapshot_id=snapshot.manifest.snapshot_id,
        profile_id="pilot",
        profile_version=1,
        step_key="test",
        analyzer_key="scanner",
        target=target,
        target_id=target_id(target),
        check_kind=CheckKind.vulnerabilities,
        worker_pool=WorkerPool.image if target.kind == "oci_image" else WorkerPool.dependencies,
        timeout_seconds=30,
    )


def report(unit, **details):
    return ScanReport(
        outcome="completed",
        coverage=ScanCoverage(unit=unit, expected=1, checked=1, skipped=0, failed=0),
        findings=(
            PackageVulnerability(
                vulnerability_id="CVE-123",
                package_name="demo",
                installed_version="1",
                severity="negligible",
                purl="pkg:pypi/demo@1",
                fixed_versions=("2",),
                **details,
            ),
        ),
    )


async def analyze(adapter, snapshot, job):
    attempt, result_id = uuid4(), uuid4()
    result = await adapter.analyze(job, snapshot, attempt_id=attempt, result_id=result_id)
    assert (
        result.run_id,
        result.execution_id,
        result.attempt_id,
        result.result_id,
        result.snapshot_id,
        result.target_id,
    ) == (job.run_id, job.execution_id, attempt, result_id, job.snapshot_id, job.target_id)
    assert [item.finding_id for item in result.findings] == [
        uuid5(result_id, str(index)) for index in range(len(result.findings))
    ]
    return result


async def test_lockfile_materialization_uses_root_limits_and_only_required_blobs(tmp_path):
    snap = Snapshot()
    job = job_for(snap, SourceTreeTarget(root="a"))
    seen = []

    async def scan(root, paths):
        seen.append(root)
        assert root.parent == tmp_path
        assert set(paths) == {
            Path("a") / name for name in ("poetry.lock", "pyproject.toml", "yarn.lock")
        }
        assert {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()} == {
            "a/poetry.lock",
            "a/pyproject.toml",
        }
        return report(
            "lockfile",
            lockfile_path="a/poetry.lock",
            ecosystem="poetry",
            title="Lockfile advisory",
            description="Review the installed dependency.",
        )

    scanner = AsyncMock()
    scanner.scan.side_effect = scan
    prov = components("trivy")
    adapter = LockfileAnalyzer(
        scanner, staging_root=tmp_path, limits=WorkspaceLimits(), provenance=prov
    )
    result = await analyze(adapter, snap, job)
    assert (
        result.provenance == prov and result.coverage.is_complete and result.coverage.unit == "file"
    )
    (item,) = result.findings
    assert (item.rule_id, item.severity, item.location.name, item.location.version) == (
        "CVE-123",
        "info",
        "demo",
        "1",
    )
    assert item.vulnerability.lockfile_path == "a/poetry.lock"
    assert item.vulnerability.fixed_versions == ("2",) and item.location.purl == "pkg:pypi/demo@1"
    assert item.context == FindingContext(
        origin="scanner_advisory",
        title="Lockfile advisory",
        description="Review the installed dependency.",
    )
    assert not seen[0].exists() and snap.read_blob.await_count == 2
    limited = LockfileAnalyzer(
        scanner, staging_root=tmp_path, limits=WorkspaceLimits(max_files=1), provenance=prov
    )
    assert (await analyze(limited, snap, job)).reason_code == "workspace_invalid"
    assert scanner.scan.await_count == 1


async def test_submitted_sbom_matches_media_and_keeps_binding_out_of_coverage(tmp_path):
    snap = Snapshot()
    (ref,) = snap.manifest.sboms
    target = SbomTarget(media_type=ref.media_type, blob_sha256=ref.blob.sha256)
    seen = []

    async def scan(path, *, media_type):
        seen.append(path)
        assert path.read_bytes() == b"document" and media_type == ref.media_type
        return report("package", namespace="debian:12", description="SBOM package advisory.")

    scanner = AsyncMock()
    scanner.scan.side_effect = scan
    adapter = SubmittedSbomAnalyzer(scanner, staging_root=tmp_path, provenance=components("grype"))
    for wrong in (
        target.model_copy(update={"media_type": "application/vnd.cyclonedx+json"}),
        target.model_copy(update={"blob_sha256": "0" * 64}),
    ):
        assert (await analyze(adapter, snap, job_for(snap, wrong))).reason_code == "target_mismatch"
    snap.read_blob.assert_not_awaited()
    result = await analyze(adapter, snap, job_for(snap, target))
    snap.read_blob.assert_awaited_once_with(ref.blob)
    assert result.scanned_image is None and result.coverage.unit == "component"
    (item,) = result.findings
    assert item.vulnerability.namespace == "debian:12"
    assert item.vulnerability.fixed_versions == ("2",)
    assert item.location == PackageLocation(name="demo", version="1", purl="pkg:pypi/demo@1")
    assert item.context == FindingContext(
        origin="scanner_advisory", description="SBOM package advisory."
    )
    assert result.coverage.expected == result.coverage.checked == 1
    assert not seen[0].exists() and not list(tmp_path.iterdir())


@pytest.mark.parametrize("contents", [b"modified", b"truncated data"])
async def test_corrupt_sbom_fails_before_scanning_and_releases_workspace(tmp_path, contents):
    snap = Snapshot()
    (ref,) = snap.manifest.sboms
    snap.raw[ref.blob] = contents
    scanner = AsyncMock()
    adapter = SubmittedSbomAnalyzer(scanner, staging_root=tmp_path, provenance=components("grype"))
    job = job_for(snap, SbomTarget(media_type=ref.media_type, blob_sha256=ref.blob.sha256))
    result = await analyze(adapter, snap, job)
    assert (result.outcome, result.reason_code) == ("failed", "snapshot_integrity_error")
    scanner.scan.assert_not_awaited()
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("failure", ["cli_timeout", "cli_unavailable", "invalid_input", "cancel"])
async def test_failure_retry_timeout_and_cancellation_clean_sbom(tmp_path, failure):
    snap = Snapshot()
    (ref,) = snap.manifest.sboms
    scanner = AsyncMock()
    if failure == "cancel":
        scanner.scan.side_effect = asyncio.CancelledError
    else:
        scanner.scan.return_value = ScannerFailure(
            category="permanent" if failure == "invalid_input" else "temporary", code=failure
        )
    adapter = SubmittedSbomAnalyzer(scanner, staging_root=tmp_path, provenance=components("grype"))
    job = job_for(snap, SbomTarget(media_type=ref.media_type, blob_sha256=ref.blob.sha256))
    if failure == "invalid_input":
        result = await analyze(adapter, snap, job)
        assert (result.outcome, result.reason_code) == ("failed", "invalid_input")
    else:
        with pytest.raises(
            {
                "cancel": asyncio.CancelledError,
                "cli_timeout": TimeoutError,
                "cli_unavailable": TransientAnalysisError,
            }[failure]
        ):
            await analyze(adapter, snap, job)
    assert not list(tmp_path.iterdir())


async def test_oci_validates_target_and_preserves_partial_coverage(tmp_path):
    snap = Snapshot()
    target = OciImageTarget(image=snap.manifest.image, platform=snap.manifest.origin.image_platform)
    requests = []

    class Fetcher:
        @asynccontextmanager
        async def fetch(self, request):
            requests.append(request)
            yield VerifiedLayout(
                path=tmp_path,
                upstream_digest="sha256:" + "b" * 64,
                local_digest="sha256:" + "c" * 64,
                config_digest="sha256:" + "d" * 64,
                platform=Platform(os="linux", architecture="arm64", variant="v8"),
            )

    scanner = AsyncMock()
    scanner.scan.return_value = ScanReport(
        outcome="partial",
        coverage=ScanCoverage(
            unit="image", expected=1, checked=0, skipped=0, failed=1, reason_codes=("image_os_eol",)
        ),
        findings=report(
            "image", layer_digest="sha256:" + "f" * 64, title="Image advisory"
        ).findings,
    )
    prov = components("skopeo", "trivy")
    adapter = OciImageAnalyzer(Fetcher(), scanner, provenance=prov)
    wrong = target.model_copy(update={"platform": OciPlatform(os="linux", architecture="amd64")})
    assert (await analyze(adapter, snap, job_for(snap, wrong))).reason_code == "target_mismatch"
    assert not requests
    result = await analyze(adapter, snap, job_for(snap, target))
    assert requests[0].project_id == "p" and requests[0].reference == target.image.reference
    assert result.target == target and result.scanned_image.platform.variant == "v8"
    assert result.scanned_image.local_manifest_digest == "sha256:" + "c" * 64
    assert result.scanned_image.upstream_manifest_digest == "sha256:" + "b" * 64
    assert (
        result.coverage.checked == 0
        and not result.coverage.is_complete
        and result.reason_code == "image_os_eol"
    )
    assert (
        result.provenance == prov
        and result.findings[0].vulnerability.layer_digest == "sha256:" + "f" * 64
    )
    (item,) = result.findings
    assert item.vulnerability.fixed_versions == ("2",)
    assert item.location == PackageLocation(name="demo", version="1", purl="pkg:pypi/demo@1")
    assert item.context == FindingContext(origin="scanner_advisory", title="Image advisory")
    failed = AsyncMock()

    class Down:
        @asynccontextmanager
        async def fetch(self, request):
            raise ImageFetchError("registry_unavailable", "temporary")
            yield

    with pytest.raises(TransientAnalysisError):
        await analyze(
            OciImageAnalyzer(Down(), failed, provenance=prov), snap, job_for(snap, target)
        )
    failed.scan.assert_not_called()


async def test_permanent_fetch_failure_returns_safe_failed_result():
    snap = Snapshot()
    target = OciImageTarget(image=snap.manifest.image, platform=snap.manifest.origin.image_platform)
    scanner = AsyncMock()
    fetcher = MagicMock()
    fetcher.fetch.return_value.__aenter__.side_effect = ImageFetchError(
        "private registry diagnostic"
    )
    prov = components("skopeo", "trivy")
    result = await analyze(
        OciImageAnalyzer(fetcher, scanner, provenance=prov), snap, job_for(snap, target)
    )
    assert result.outcome == "failed" and result.reason_code == "image_fetch_failed"
    assert result.scanned_image is None
    assert [c.name for c in result.provenance] == ["skopeo"]
    assert "private registry diagnostic" not in result.model_dump_json()
    scanner.scan.assert_not_awaited()


async def test_retry_uses_the_new_attempt_and_result_ids(tmp_path):
    snap = Snapshot()
    (ref,) = snap.manifest.sboms
    job = job_for(snap, SbomTarget(media_type=ref.media_type, blob_sha256=ref.blob.sha256))
    scanner = AsyncMock()
    scanner.scan.side_effect = [
        ScannerFailure(category="temporary", code="database_unavailable"),
        report("package"),
    ]
    adapter = SubmittedSbomAnalyzer(scanner, staging_root=tmp_path, provenance=components("grype"))
    with pytest.raises(TransientAnalysisError, match="database_unavailable"):
        await analyze(adapter, snap, job)
    first_path = scanner.scan.await_args.args[0]
    assert not first_path.exists()
    result = await analyze(adapter, snap, job)
    second_path = scanner.scan.await_args.args[0]
    assert first_path != second_path and not second_path.exists()
    assert result.outcome == "completed" and result.findings[0].vulnerability.fixed_versions == (
        "2",
    )
    assert result.findings[0].context is None
    assert "context" not in result.findings[0].model_dump()
