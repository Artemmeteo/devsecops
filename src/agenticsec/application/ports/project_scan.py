from typing import Protocol
from uuid import UUID

from agenticsec.project_inputs.models import BlobRef, Digest, Manifest
from agenticsec.project_runs.jobs import AnalyzerJob
from agenticsec.project_runs.results import AnalyzerResult


class TransientAnalysisError(RuntimeError):
    """The analysis dependency may succeed on a later attempt."""


class VerifiedSnapshot(Protocol):
    @property
    def manifest(self) -> Manifest:
        """The verified manifest of the opened snapshot."""
        ...

    async def read_blob(self, ref: BlobRef) -> bytes:
        """Require a member of this manifest. Verify its size and SHA-256 before returning bytes."""
        ...


class SnapshotReader(Protocol):
    async def open(self, project_id: str, snapshot_id: Digest) -> VerifiedSnapshot:
        """Open only a manifest matching both the project and the canonical snapshot digest."""
        ...


class Analyzer(Protocol):
    async def analyze(
        self,
        job: AnalyzerJob,
        snapshot: VerifiedSnapshot,
        *,
        attempt_id: UUID,
        result_id: UUID,
    ) -> AnalyzerResult:
        """Use the supplied IDs. Invalid input raises ValueError. Temporary failures can retry."""
        ...
