from uuid import UUID

from agenticsec.application.ports.project_scan import VerifiedSnapshot
from agenticsec.project_runs.foundation_profile import FOUNDATION_CODE, FOUNDATION_CONFIG
from agenticsec.project_runs.jobs import AnalyzerJob
from agenticsec.project_runs.profiles import ProfileStep
from agenticsec.project_runs.results import AnalyzerResult, ComponentVersion, Coverage
from agenticsec.project_runs.targets import SourceTreeTarget


class _FoundationScan:
    step: ProfileStep
    extensions: tuple[str, ...]

    async def analyze(
        self,
        job: AnalyzerJob,
        snapshot: VerifiedSnapshot,
        *,
        attempt_id: UUID,
        result_id: UUID,
    ) -> AnalyzerResult:
        if (
            not isinstance(job.target, SourceTreeTarget)
            or job.worker_pool != self.step.worker_pool
            or job.analyzer_key != self.step.analyzer_key
            or job.check_kind != self.step.check_kind
        ):
            raise ValueError("unsupported_foundation_job")
        prefix = f"{job.target.root}/" if job.target.root else ""
        checked = 0
        for item in snapshot.manifest.files:
            if item.path.startswith(prefix) and item.path.lower().endswith(self.extensions):
                await snapshot.read_blob(item.blob)
                checked += 1
        return AnalyzerResult(
            run_id=job.run_id,
            execution_id=job.execution_id,
            attempt_id=attempt_id,
            result_id=result_id,
            snapshot_id=job.snapshot_id,
            analyzer_key=job.analyzer_key,
            target=job.target,
            target_id=job.target_id,
            outcome="completed" if checked else "skipped",
            reason_code=None if checked else "no_matching_files",
            coverage=Coverage(unit="file", expected=checked, checked=checked, skipped=0, failed=0),
            provenance=(ComponentVersion(kind="tool", name=job.analyzer_key, version="1"),),
        )


class FoundationCodeAnalyzer(_FoundationScan):
    step = FOUNDATION_CODE
    extensions = (".py",)


class FoundationConfigAnalyzer(_FoundationScan):
    step = FOUNDATION_CONFIG
    extensions = (".json", ".toml", ".yaml", ".yml")
