from typing import Protocol
from uuid import UUID

from agenticsec.project_inputs.models import Digest

from .models import AnalyzerKey, AttemptOutcome, ProjectRun


class RunStoreError(RuntimeError):
    """Safe error at the run storage boundary."""


class RunNotFoundError(RunStoreError):
    """The parent or attempt of a write does not exist."""


class ProjectRunStore(Protocol):
    async def create_run(self, project_id: str, snapshot_id: Digest) -> UUID: ...

    async def register_execution(self, run_id: UUID, analyzer_key: AnalyzerKey) -> UUID:
        """Return the existing execution ID on repeat registration."""
        ...

    async def start_attempt(self, execution_id: UUID) -> UUID:
        """Allocate a new attempt with the next number within this execution."""
        ...

    async def finish_attempt(self, attempt_id: UUID, outcome: AttemptOutcome) -> bool:
        """Return True if committed, False if the attempt was already terminal."""
        ...

    async def get_run(self, run_id: UUID) -> ProjectRun | None: ...
