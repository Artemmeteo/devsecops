from collections.abc import Mapping
from dataclasses import dataclass
from hashlib import sha256
from uuid import UUID

from agenticsec.api.project_schemas import RunReportResponse
from agenticsec.application.ports.project_scan import Analyzer, SnapshotReader, VerifiedSnapshot
from agenticsec.project_inputs.models import BlobRef, Digest, Manifest, SourceFileRef
from agenticsec.project_runs.jobs import AnalyzerJob, CheckKind, WorkerPool
from agenticsec.project_runs.planning import plan_run
from agenticsec.project_runs.profiles import AnalyzerProfile, ProfileStep
from agenticsec.project_runs.results import AnalyzerResult, Coverage
from agenticsec.project_runs.targets import SourceTreeTarget, target_id


@dataclass(frozen=True)
class MemorySnapshot:
    manifest: Manifest
    blobs: Mapping[Digest, bytes]

    async def read_blob(self, ref: BlobRef) -> bytes:
        if not any(item.blob == ref for item in (*self.manifest.files, *self.manifest.sboms)):
            raise ValueError("blob_outside_snapshot")
        content = self.blobs[ref.sha256]
        if len(content) != ref.size or sha256(content).hexdigest() != ref.sha256:
            raise ValueError("blob_integrity_mismatch")
        return content


@dataclass(frozen=True)
class MemorySnapshotReader:
    snapshot: VerifiedSnapshot

    async def open(self, project_id: str, snapshot_id: Digest) -> VerifiedSnapshot:
        manifest = self.snapshot.manifest
        if manifest.project_id != project_id or manifest.snapshot_id != snapshot_id:
            raise ValueError("snapshot_not_found")
        return self.snapshot


class FakeTextAnalyzer:
    async def analyze(
        self,
        job: AnalyzerJob,
        snapshot: VerifiedSnapshot,
        *,
        attempt_id: UUID,
        result_id: UUID,
    ) -> AnalyzerResult:
        assert isinstance(job.target, SourceTreeTarget)
        prefix = f"{job.target.root}/" if job.target.root else ""
        files = [item for item in snapshot.manifest.files if item.path.startswith(prefix)]
        skipped = 0
        for item in files:
            if b"\x00" in await snapshot.read_blob(item.blob):
                skipped += 1
        return AnalyzerResult(
            run_id=job.run_id,
            execution_id=job.execution_id,
            attempt_id=attempt_id,
            result_id=result_id,
            snapshot_id=job.snapshot_id,
            analyzer_key=job.analyzer_key,
            target_id=job.target_id,
            target=job.target,
            outcome="partial" if skipped else "completed",
            reason_code="binary_file" if skipped else None,
            coverage=Coverage(
                unit="file",
                expected=len(files),
                checked=len(files) - skipped,
                skipped=skipped,
                failed=0,
            ),
        )


async def test_project_scan_from_verified_snapshot_to_report() -> None:
    files: list[SourceFileRef] = []
    blobs: dict[Digest, bytes] = {}
    for path, content in (
        ("src/main.py", b"pass\n"),
        ("assets/readme.txt", b"text"),
        ("assets/icon.bin", b"\x00"),
    ):
        ref = BlobRef(sha256=sha256(content).hexdigest(), size=len(content))
        files.append(SourceFileRef(path=path, blob=ref))
        blobs[ref.sha256] = content
    manifest = Manifest(project_id="demo", files=tuple(files))
    reader: SnapshotReader = MemorySnapshotReader(MemorySnapshot(manifest, blobs))
    analyzer: Analyzer = FakeTextAnalyzer()
    profile = AnalyzerProfile(
        profile_id="text-analysis",
        profile_version=2,
        steps=tuple(
            ProfileStep(
                step_key=root,
                analyzer_key="fake.text",
                check_kind=CheckKind.sast,
                worker_pool=WorkerPool.code,
                target_kind="source_tree",
                source_root=root,
                requirement="required",
                timeout_seconds=10,
            )
            for root in ("src", "assets")
        ),
    )
    run_id = UUID(int=1)
    execution_ids = (UUID(int=2), UUID(int=3))
    plan = plan_run(
        manifest.project_id,
        run_id,
        manifest,
        profile,
        new_execution_id=iter(execution_ids).__next__,
    )
    attempt_ids = (UUID(int=4), UUID(int=5))
    result_ids = (UUID(int=6), UUID(int=7))
    results: list[AnalyzerResult] = []
    for planned, attempt_id, result_id in zip(plan.jobs, attempt_ids, result_ids, strict=True):
        job = AnalyzerJob.model_validate_json(planned.model_dump_json())
        assert job == planned
        snapshot = await reader.open(job.project_id, job.snapshot_id)
        results.append(
            await analyzer.analyze(job, snapshot, attempt_id=attempt_id, result_id=result_id)
        )

    report = RunReportResponse(
        run_id=plan.run_id,
        snapshot_id=plan.snapshot_id,
        profile_id=plan.profile_id,
        profile_version=plan.profile_version,
        outcome="partial",
        results=tuple(results),
        omissions=plan.omissions,
    )
    restored = RunReportResponse.model_validate_json(report.model_dump_json())
    assert (restored.run_id, restored.snapshot_id) == (run_id, manifest.snapshot_id)
    assert (restored.profile_id, restored.profile_version) == (
        profile.profile_id,
        profile.profile_version,
    )
    assert restored.outcome == "partial" and restored.omissions == ()
    assert [r.outcome for r in restored.results] == ["completed", "partial"]
    for index, result in enumerate(restored.results):
        step = profile.steps[index]
        target = SourceTreeTarget(root=step.source_root)
        assert (result.run_id, result.snapshot_id) == (run_id, manifest.snapshot_id)
        assert result.execution_id == execution_ids[index]
        assert (result.attempt_id, result.result_id) == (attempt_ids[index], result_ids[index])
        assert (result.analyzer_key, result.target, result.target_id) == (
            step.analyzer_key,
            target,
            target_id(target),
        )
    assert restored.results[1].reason_code == "binary_file"
    assert restored.results[1].coverage == Coverage(
        unit="file", expected=2, checked=1, skipped=1, failed=0
    )
