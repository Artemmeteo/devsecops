import asyncio
import json
from collections.abc import Sequence
from hashlib import sha256
from uuid import uuid4

from agenticsec.api.project_schemas import CreateRunRequest
from agenticsec.application.ports.project_scan import SnapshotReader
from agenticsec.project_inputs.store import SnapshotError
from agenticsec.project_runs.planning import plan_run
from agenticsec.project_runs.profiles import AnalyzerProfile
from agenticsec.project_runs.submission import RunSubmission, RunSubmissionStore, SubmissionReceipt


class ProfileNotFoundError(LookupError):
    """The requested profile version is not enabled on this server."""


class ProjectRuns:
    def __init__(
        self,
        submissions: RunSubmissionStore,
        profiles: Sequence[AnalyzerProfile],
        snapshots: SnapshotReader | None,
    ) -> None:
        self._submissions = submissions
        self._profiles = {(p.profile_id, p.profile_version): p for p in profiles}
        self._snapshots = snapshots

    async def create(
        self, project_id: str, request: CreateRunRequest, idempotency_key: str
    ) -> SubmissionReceipt:
        normalized = json.dumps(
            request.model_dump(mode="json"), sort_keys=True, separators=(",", ":")
        )
        request_hash = sha256(normalized.encode("utf-8")).hexdigest()
        previous = await self._submissions.find_submission(
            project_id, idempotency_key, request_hash
        )
        if previous is not None:
            return previous

        profile = self._profiles.get((request.profile_id, request.profile_version))
        if profile is None:
            raise ProfileNotFoundError("profile_not_found")
        if self._snapshots is None:
            raise SnapshotError("snapshot_unavailable")
        snapshot = await self._snapshots.open(project_id, request.snapshot_id)
        plan = await asyncio.to_thread(plan_run, project_id, uuid4(), snapshot.manifest, profile)
        return await self._submissions.submit(
            RunSubmission(
                plan=plan,
                ci_run_id=request.ci_run_id,
                idempotency_key=idempotency_key,
                request_hash=request_hash,
            )
        )
