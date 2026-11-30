from collections.abc import Set
from typing import Literal, Self
from uuid import UUID

import asyncpg
from pydantic import model_validator

from .jobs import Requirement
from .planning import PlanOmission
from .postgres import _database_errors
from .queries import (
    ExecutionProjection,
    RunProjection,
    RunReportProjection,
    RunStatusProjection,
    aggregate_outcome,
    aggregate_status,
)
from .results import AnalyzerResult

# Each projection reads its complete view from one statement snapshot.
_STATUS = """
SELECT jsonb_build_object(
    'run_id', r.id, 'project_id', r.project_id, 'snapshot_id', r.snapshot_id,
    'profile_id', r.profile_id, 'profile_version', r.profile_version,
    'executions', ARRAY(
        SELECT jsonb_build_object(
            'execution_id', e.id, 'step_key', e.step_key, 'analyzer_key', e.analyzer_key,
            'target_id', e.target_id, 'status', e.status,
            'dispatch_generation', e.dispatch_generation
        )
        FROM analyzer_executions e
        WHERE e.run_id = r.id AND e.step_key IS NOT NULL
        ORDER BY e.plan_order
    )
)::text
FROM project_runs r
WHERE r.id = $1 AND r.project_id = ANY($2::text[]) AND r.profile_version IS NOT NULL
"""

_REPORT = """
SELECT jsonb_build_object(
    'run_id', r.id, 'project_id', r.project_id, 'snapshot_id', r.snapshot_id,
    'profile_id', r.profile_id, 'profile_version', r.profile_version, 'omissions', r.omissions,
    'executions', ARRAY(
        SELECT jsonb_build_object(
            'execution_id', e.id, 'step_key', e.step_key, 'analyzer_key', e.analyzer_key,
            'target_id', e.target_id, 'status', e.status,
            'dispatch_generation', e.dispatch_generation,
            'requirement', COALESCE(e.job -> 'requirement', '"required"'::jsonb),
            'attempt_id', a.id, 'result_id', a.result_id, 'attempt_status', a.status,
            'result', a.result
        )
        FROM analyzer_executions e
        LEFT JOIN analyzer_attempts a ON a.execution_id = e.id AND a.id = e.final_attempt_id
        WHERE e.run_id = r.id AND e.step_key IS NOT NULL
        ORDER BY e.plan_order
    )
)::text
FROM project_runs r
WHERE r.id = $1 AND r.project_id = ANY($2::text[]) AND r.profile_version IS NOT NULL
"""


class _RunStatusRow(RunProjection):
    executions: tuple[ExecutionProjection, ...]


class _ReportExecution(ExecutionProjection):
    requirement: Requirement
    attempt_id: UUID | None
    result_id: UUID | None
    attempt_status: Literal["succeeded", "failed"] | None
    result: AnalyzerResult | None

    @model_validator(mode="after")
    def check_final_result(self) -> Self:
        result = self.result
        if self.status == "finished":
            if (
                result is None
                or result.attempt_id != self.attempt_id
                or result.result_id != self.result_id
                or result.execution_id != self.execution_id
                or result.analyzer_key != self.analyzer_key
                or result.target_id != self.target_id
                or self.attempt_status != ("failed" if result.outcome == "failed" else "succeeded")
            ):
                raise ValueError("invalid_final_attempt")
        elif self.attempt_id is not None or result is not None:
            raise ValueError("unexpected_final_attempt")
        return self


class _RunReportRow(RunProjection):
    executions: tuple[_ReportExecution, ...]
    omissions: tuple[PlanOmission, ...]

    @model_validator(mode="after")
    def check_run_identity(self) -> Self:
        for execution in self.executions:
            result = execution.result
            if result is not None and (
                result.run_id != self.run_id or result.snapshot_id != self.snapshot_id
            ):
                raise ValueError("result_run_mismatch")
        return self


class PostgresRunQueries:
    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    async def get_status(
        self, run_id: UUID, allowed_projects: Set[str]
    ) -> RunStatusProjection | None:
        with _database_errors():
            document = await self._pool.fetchval(_STATUS, run_id, sorted(allowed_projects))
            if document is None:
                return None
            row = _RunStatusRow.model_validate_json(document)
            return RunStatusProjection(
                run_id=row.run_id,
                project_id=row.project_id,
                snapshot_id=row.snapshot_id,
                profile_id=row.profile_id,
                profile_version=row.profile_version,
                status=aggregate_status(row.executions),
                executions=row.executions,
            )

    async def get_report(
        self, run_id: UUID, allowed_projects: Set[str]
    ) -> RunReportProjection | Literal["not_ready"] | None:
        with _database_errors():
            document = await self._pool.fetchval(_REPORT, run_id, sorted(allowed_projects))
            if document is None:
                return None
            row = _RunReportRow.model_validate_json(document)
            results = tuple(e.result for e in row.executions if e.result is not None)
            if len(results) != len(row.executions):
                return "not_ready"
            required_execution_ids = {
                e.execution_id for e in row.executions if e.requirement == "required"
            }
            return RunReportProjection(
                run_id=row.run_id,
                project_id=row.project_id,
                snapshot_id=row.snapshot_id,
                profile_id=row.profile_id,
                profile_version=row.profile_version,
                outcome=aggregate_outcome(results, row.omissions, required_execution_ids),
                results=results,
                omissions=row.omissions,
            )
