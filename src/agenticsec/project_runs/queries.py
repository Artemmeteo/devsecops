from collections.abc import Sequence, Set
from typing import Literal, Protocol
from uuid import UUID

from pydantic import Field

from agenticsec.project_inputs.models import Digest

from .models import AnalyzerKey, RunModel
from .planning import PlanOmission
from .results import AnalyzerResult

type RunStatus = Literal["pending_dispatch", "queued", "running", "finished"]
type RunOutcome = Literal["completed", "skipped", "partial", "failed"]


class ExecutionProjection(RunModel):
    execution_id: UUID
    step_key: AnalyzerKey
    analyzer_key: AnalyzerKey
    target_id: Digest
    status: RunStatus
    dispatch_generation: int = Field(ge=0, strict=True)


class RunProjection(RunModel):
    run_id: UUID
    project_id: str = Field(min_length=1)
    snapshot_id: Digest
    profile_id: AnalyzerKey
    profile_version: int = Field(ge=1, strict=True)


class RunStatusProjection(RunProjection):
    status: RunStatus
    executions: tuple[ExecutionProjection, ...]


class RunReportProjection(RunProjection):
    outcome: RunOutcome
    results: tuple[AnalyzerResult, ...]
    omissions: tuple[PlanOmission, ...]


class RunQueries(Protocol):
    async def get_status(
        self, run_id: UUID, allowed_projects: Set[str]
    ) -> RunStatusProjection | None:
        """Return None when the pipeline run is absent or outside the allowed projects."""
        ...

    async def get_report(
        self, run_id: UUID, allowed_projects: Set[str]
    ) -> RunReportProjection | Literal["not_ready"] | None:
        """Return not_ready while the visible run still has unfinished executions."""
        ...


def aggregate_status(executions: Sequence[ExecutionProjection]) -> RunStatus:
    if all(execution.status == "finished" for execution in executions):
        return "finished"
    if any(
        execution.status in ("running", "finished")
        or (execution.status == "pending_dispatch" and execution.dispatch_generation > 1)
        for execution in executions
    ):
        return "running"
    if any(execution.status == "pending_dispatch" for execution in executions):
        return "pending_dispatch"
    return "queued"


def aggregate_outcome(
    results: Sequence[AnalyzerResult],
    omissions: Sequence[PlanOmission],
    required_execution_ids: Set[UUID],
) -> RunOutcome:
    outcomes = {result.outcome for result in results}
    if "partial" in outcomes:
        return "partial"
    if (
        "failed" in outcomes
        or any(omission.requirement == "required" for omission in omissions)
        or any(
            result.outcome == "skipped" and result.execution_id in required_execution_ids
            for result in results
        )
    ):
        return "partial" if "completed" in outcomes else "failed"
    return "completed" if "completed" in outcomes else "skipped"
