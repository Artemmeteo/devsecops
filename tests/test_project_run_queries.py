import json
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from agenticsec.project_runs.planning import PlanOmission
from agenticsec.project_runs.port import RunStoreError
from agenticsec.project_runs.postgres_queries import PostgresRunQueries
from agenticsec.project_runs.queries import (
    ExecutionProjection,
    RunQueries,
    aggregate_outcome,
    aggregate_status,
)
from agenticsec.project_runs.results import AnalyzerResult, Coverage
from agenticsec.project_runs.targets import SourceTreeTarget, target_id


@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        ((), "finished"),
        (("finished", "finished"), "finished"),
        (("finished", "pending_dispatch"), "running"),
        (("queued", "running"), "running"),
        (("queued", "pending_dispatch"), "pending_dispatch"),
        (("queued", "queued"), "queued"),
    ],
)
def test_aggregate_status(statuses, expected):
    executions = [
        ExecutionProjection(
            execution_id=uuid4(),
            step_key=f"step-{i}",
            analyzer_key="smoke.code",
            target_id="a" * 64,
            status=status,
            dispatch_generation=1,
        )
        for i, status in enumerate(statuses)
    ]
    assert aggregate_status(executions) == expected


def test_pending_retry_counts_as_progress():
    execution = ExecutionProjection(
        execution_id=uuid4(),
        step_key="code",
        analyzer_key="smoke.code",
        target_id="a" * 64,
        status="pending_dispatch",
        dispatch_generation=2,
    )
    assert aggregate_status((execution,)) == "running"


@pytest.mark.parametrize(
    ("outcomes", "requirements", "required_indices", "expected"),
    [
        ((), (), (), "skipped"),
        ((), ("optional",), (), "skipped"),
        ((), ("required",), (), "failed"),
        (("skipped",), ("optional",), (), "skipped"),
        (("skipped",), ("required",), (), "failed"),
        (("skipped",), (), (0,), "failed"),
        (("failed", "skipped"), (), (), "failed"),
        (("completed", "skipped"), ("optional",), (0,), "completed"),
        (("completed", "skipped"), (), (1,), "partial"),
        (("completed", "failed"), (), (), "partial"),
        (("completed",), ("optional", "required"), (), "partial"),
        (("partial",), (), (), "partial"),
        (("partial", "skipped"), (), (1,), "partial"),
        (("failed", "partial"), ("required",), (), "partial"),
    ],
)
def test_aggregate_outcome(outcomes, requirements, required_indices, expected):
    target = SourceTreeTarget()
    results = tuple(
        AnalyzerResult(
            result_id=uuid4(),
            run_id=uuid4(),
            execution_id=uuid4(),
            attempt_id=uuid4(),
            snapshot_id="a" * 64,
            analyzer_key="smoke.code",
            target_id=target_id(target),
            target=target,
            outcome=outcome,
            reason_code=None if outcome == "completed" else "test_reason",
            coverage=Coverage(
                unit="file", expected=1, checked=int(outcome == "completed"), skipped=0, failed=0
            ),
        )
        for outcome in outcomes
    )
    omissions = tuple(
        PlanOmission(
            step_key=f"step-{i}",
            target_kind="sbom",
            requirement=requirement,
            reason_code="sbom_missing",
        )
        for i, requirement in enumerate(requirements)
    )
    required_execution_ids = {results[index].execution_id for index in required_indices}
    assert aggregate_outcome(results, omissions, required_execution_ids) == expected


@pytest.mark.parametrize("method", ["get_status", "get_report"])
async def test_absence_and_read_errors_have_distinct_outcomes(method):
    pool = AsyncMock()
    pool.fetchval.side_effect = [None, OSError("private_driver_details"), "private_invalid_json"]
    queries: RunQueries = PostgresRunQueries(pool)
    read = getattr(queries, method)
    run_id = uuid4()
    allowed = frozenset({"demo", "other"})
    assert await read(run_id, allowed) is None
    assert pool.fetchval.await_args.args[1:] == (run_id, ["demo", "other"])
    for _ in range(2):
        with pytest.raises(RunStoreError, match="project_run_storage_error") as error:
            await read(run_id, allowed)
        assert "private" not in str(error.value)


async def test_not_ready_is_distinct_from_absent_report():
    run_id = uuid4()
    pool = AsyncMock()
    pool.fetchval.return_value = json.dumps(
        {
            "run_id": str(run_id),
            "project_id": "demo",
            "snapshot_id": "a" * 64,
            "profile_id": "smoke",
            "profile_version": 1,
            "omissions": [],
            "executions": [
                {
                    "execution_id": str(uuid4()),
                    "step_key": "code",
                    "analyzer_key": "smoke.code",
                    "target_id": "b" * 64,
                    "status": "queued",
                    "dispatch_generation": 1,
                    "requirement": "required",
                    "attempt_id": None,
                    "result_id": None,
                    "attempt_status": None,
                    "result": None,
                }
            ],
        }
    )
    assert await PostgresRunQueries(pool).get_report(run_id, {"demo"}) == "not_ready"
