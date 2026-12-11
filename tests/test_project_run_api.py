import json
from hashlib import sha256
from io import BytesIO
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from agenticsec.app import create_app
from agenticsec.config import Settings
from agenticsec.project_inputs.local_reader import LocalSnapshotReader, project_snapshot_store
from agenticsec.project_inputs.store import SnapshotIntegrityError
from agenticsec.project_runs.foundation_profile import FOUNDATION_SMOKE
from agenticsec.project_runs.port import RunStoreError
from agenticsec.project_runs.queries import (
    ExecutionProjection,
    RunReportProjection,
    RunStatusProjection,
)
from agenticsec.project_runs.results import (
    AnalyzerResult,
    Coverage,
    FileLocation,
    Finding,
    FindingContext,
)
from agenticsec.project_runs.submission import (
    IdempotencyConflictError,
    RunAdmissionFullError,
    SubmissionReceipt,
)
from agenticsec.project_runs.targets import SourceTreeTarget, target_id
from agenticsec.services.project_access import ProjectUploadGrant
from agenticsec.services.project_runs import ProjectRuns
from tests.conftest import serve_app
from tests.fakes import DATABASE_DSN, create_healthy_pool
from tests.test_snapshot_upload_api import forbidden_body

URL = "/api/v1/projects/demo/runs"
AUTH = {"Authorization": "Bearer demo-client"}
HEADERS = AUTH | {"Idempotency-Key": "build-1"}
OTHER = {"Authorization": "Bearer other-client"}


def run_settings(root):
    return Settings(
        database_dsn=DATABASE_DSN,
        snapshot_root=root,
        foundation_smoke_enabled=True,
        snapshot_upload_grants=tuple(
            ProjectUploadGrant(project_id=project, token_sha256=sha256(token.encode()).hexdigest())
            for project, token in (
                ("demo", "demo-client"),
                ("shared", "demo-client"),
                ("other", "other-client"),
            )
        ),
    )


@pytest.fixture
async def api(tmp_path):
    app = create_app(run_settings(tmp_path), create_healthy_pool)
    snapshot_id = project_snapshot_store(tmp_path, "demo").build(
        "demo", [("app.py", BytesIO(b"# test"))]
    )
    request = dict(
        snapshot_id=snapshot_id, profile_id="foundation-smoke", profile_version=1, ci_run_id="ci-1"
    )
    submissions = AsyncMock()
    submissions.find_submission.return_value = None
    reader = LocalSnapshotReader(tmp_path, {"demo"})
    async with serve_app(app) as client:
        app.state.project_runs = ProjectRuns(submissions, [FOUNDATION_SMOKE], reader)
        app.state.run_queries = AsyncMock()
        yield client, app, submissions, request


async def test_create_and_replay_after_reader_and_profile_removed(api):
    client, app, store, request = api

    def committed(submission):
        return SubmissionReceipt(run_id=submission.plan.run_id, replayed=False)

    store.submit.side_effect = committed
    first = await client.post(URL, json=request, headers=HEADERS)
    assert first.status_code == 202
    saved = store.submit.await_args.args[0]
    assert [job.worker_pool for job in saved.plan.jobs] == ["code", "config"]
    assert first.json() == {"run_id": str(saved.plan.run_id), "status": "pending_dispatch"}
    assert first.headers["Location"] == f"/api/v1/runs/{saved.plan.run_id}"

    def lookup(project, key, digest):
        assert (project, key) == ("demo", "build-1")
        if digest != saved.request_hash:
            raise IdempotencyConflictError
        return SubmissionReceipt(run_id=saved.plan.run_id, replayed=True)

    store.find_submission.side_effect = lookup
    app.state.project_runs = ProjectRuns(store, [], None)
    repeat = await client.post(
        URL,
        content=json.dumps(dict(reversed(request.items())), indent=2),
        headers=HEADERS | {"Content-Type": "application/json"},
    )
    assert repeat.status_code == 202
    assert repeat.json() == first.json() and repeat.headers["Location"] == first.headers["Location"]
    for field, value in (
        ("snapshot_id", "a" * 64),
        ("profile_id", "other"),
        ("profile_version", 2),
        ("ci_run_id", "ci-2"),
    ):
        conflict = await client.post(URL, json=request | {field: value}, headers=HEADERS)
        assert conflict.status_code == 409 and conflict.json() == {"code": "idempotency_conflict"}
    store.submit.assert_awaited_once()


@pytest.mark.parametrize(
    "headers,status,code",
    [
        ({}, 401, "invalid_token"),
        (
            [("Authorization", "Bearer demo-client"), ("Authorization", "Bearer demo-client")],
            401,
            "invalid_token",
        ),
        (OTHER, 403, "project_access_denied"),
        (AUTH, 400, "invalid_idempotency_key"),
        (HEADERS | {"Idempotency-Key": "a" * 129}, 400, "invalid_idempotency_key"),
        (HEADERS | {"Idempotency-Key": "bad key"}, 400, "invalid_idempotency_key"),
        ([*HEADERS.items(), ("Idempotency-Key", "another")], 400, "invalid_idempotency_key"),
    ],
)
async def test_authorization_and_key_before_body(api, headers, status, code):
    client, _, store, _ = api
    result = await client.post(URL, headers=headers, content=forbidden_body())
    assert result.status_code == status and result.json() == {"code": code}
    store.find_submission.assert_not_called()


@pytest.mark.parametrize(
    "error,status,code",
    [
        (RunAdmissionFullError, 503, "run_admission_full"),
        (RunStoreError, 503, "run_store_unavailable"),
        (IdempotencyConflictError, 409, "idempotency_conflict"),
    ],
)
async def test_submit_failure_does_not_return_location(api, error, status, code):
    client, _, store, request = api
    store.submit.side_effect = error("private_detail")
    response = await client.post(URL, headers=HEADERS, json=request)
    assert response.status_code == status and response.json() == {"code": code}
    assert "location" not in response.headers
    if status == 503:
        assert int(response.headers["Retry-After"]) > 0


async def test_new_run_requires_registered_profile_and_project_snapshot(api):
    client, app, store, request = api
    for changes, code in (
        ({"profile_version": 2}, "profile_not_found"),
        ({"snapshot_id": "f" * 64}, "snapshot_not_found"),
    ):
        response = await client.post(URL, headers=HEADERS, json=request | changes)
        assert response.status_code == 404 and response.json() == {"code": code}
    unwell = AsyncMock()
    unwell.open.side_effect = SnapshotIntegrityError("private")
    app.state.project_runs = ProjectRuns(store, [FOUNDATION_SMOKE], unwell)
    response = await client.post(URL, headers=HEADERS, json=request)
    assert response.status_code == 503 and response.json() == {"code": "snapshot_unavailable"}
    store.submit.assert_not_called()


async def test_reject_invalid_body(api):
    client, _, store, _ = api
    for body, media, status, code in (
        (b"{}", "text/plain", 415, "unsupported_media_type"),
        (b'{"private": 1}', "application/json", 422, "invalid_run_request"),
        (b"x" * 65537, "application/json", 413, "request_too_large"),
    ):
        response = await client.post(URL, headers=HEADERS | {"Content-Type": media}, content=body)
        assert response.status_code == status and response.json() == {"code": code}
    store.find_submission.assert_not_called()


async def test_status_and_partial_report_are_scoped_and_use_public_dtos(api):
    client, app, _, request = api
    queries = app.state.run_queries
    run_id = uuid4()
    target = SourceTreeTarget()
    identity = dict(
        run_id=run_id,
        project_id="demo",
        snapshot_id=request["snapshot_id"],
        profile_id="foundation-smoke",
        profile_version=1,
    )
    execution = ExecutionProjection(
        execution_id=uuid4(),
        step_key="code",
        analyzer_key="foundation.code",
        target_id=target_id(target),
        status="running",
        dispatch_generation=1,
    )
    progress = RunStatusProjection(**identity, executions=(execution,), status="running")
    legacy_finding = Finding(
        finding_id=uuid4(),
        rule_id="fixture.rule",
        severity="medium",
        location=FileLocation(path="app.py", start_line=1),
    )
    result = AnalyzerResult(
        run_id=run_id,
        execution_id=execution.execution_id,
        result_id=uuid4(),
        attempt_id=uuid4(),
        snapshot_id=request["snapshot_id"],
        analyzer_key=execution.analyzer_key,
        target_id=execution.target_id,
        target=target,
        outcome="partial",
        reason_code="read_failed",
        findings=(legacy_finding,),
        coverage=Coverage(unit="file", expected=2, checked=1, skipped=0, failed=1),
    )

    class AdapterResult(AnalyzerResult):
        raw_output: str

    class AdapterContext(FindingContext):
        raw_output: str

    contextual_finding = Finding(
        finding_id=uuid4(),
        rule_id="fixture.rule",
        severity="medium",
        location=FileLocation(path="app.py", start_line=1),
        context=AdapterContext(
            origin="scanner_rule",
            title="  Fixture rule  ",
            description="First line\r\nSecond line",
            remediation="Review the setting",
            raw_output="private-context-data",
        ),
    )
    extended = AdapterResult.model_validate(
        result.model_dump()
        | {
            "execution_id": uuid4(),
            "result_id": uuid4(),
            "attempt_id": uuid4(),
            "analyzer_key": "test.files",
            "raw_output": "private-adapter-data",
            "findings": (contextual_finding,),
            "coverage": result.coverage.model_dump() | {"reason_codes": ["read_failed"]},
            "coverage_detail": {
                "languages": {
                    "python": {
                        "expected": 2,
                        "checked": 1,
                        "skipped": 0,
                        "failed": 1,
                        "reasons": {"read_failed": {"count": 1, "sample_paths": ["app.py"]}},
                    }
                },
                "policy_exclusions": {},
            },
        }
    )
    partial = RunReportProjection(
        **identity, outcome="partial", results=(extended, result), omissions=()
    )
    path = f"/api/v1/runs/{run_id}"
    queries.get_status.return_value = progress
    queries.get_report.return_value = "not_ready"
    status = await client.get(path, headers=AUTH)
    assert status.status_code == 200 and status.json()["status"] == "running"
    assert "project_id" not in status.json()
    assert "dispatch_generation" not in status.json()["executions"][0]
    for suffix in ("/report", "/report/coverage"):
        assert (await client.get(path + suffix)).status_code == 401
        pending = await client.get(path + suffix, headers=AUTH)
        assert pending.status_code == 409 and pending.json() == {"code": "report_not_ready"}
    queries.get_report.return_value = partial
    report = await client.get(path + "/report", headers=AUTH)
    assert report.status_code == 200 and report.json()["outcome"] == "partial"
    public = extended.model_dump(mode="json", exclude={"raw_output"})
    results = report.json()["results"]
    assert results == [public, result.model_dump(mode="json")]
    legacy_json = {
        "finding_id": str(legacy_finding.finding_id),
        "rule_id": "fixture.rule",
        "severity": "medium",
        "location": {"kind": "file", "path": "app.py", "start_line": 1, "end_line": None},
    }
    assert results[1]["findings"] == [legacy_json]
    assert results[0]["findings"] == [
        legacy_json
        | {
            "finding_id": str(contextual_finding.finding_id),
            "context": {
                "origin": "scanner_rule",
                "title": "Fixture rule",
                "description": "First line\nSecond line",
                "remediation": "Review the setting",
            },
        }
    ]
    coverage = await client.get(path + "/report/coverage", headers=AUTH)
    assert coverage.status_code == 200
    assert coverage.json() == {
        "run_id": str(run_id),
        "snapshot_id": request["snapshot_id"],
        "results": [
            {
                "execution_id": str(extended.execution_id),
                "result_id": str(extended.result_id),
                "coverage_detail": public["coverage_detail"],
            },
            {
                "execution_id": str(result.execution_id),
                "result_id": str(result.result_id),
                "coverage_detail": None,
            },
        ],
    }
    for read in (queries.get_status, queries.get_report):
        read.assert_awaited_with(run_id, {"demo", "shared"})
        read.side_effect = None
        read.return_value = None
    for suffix, read in (
        ("", queries.get_status),
        ("/report", queries.get_report),
        ("/report/coverage", queries.get_report),
    ):
        read.side_effect = None
        denied = await client.get(path + suffix, headers=OTHER)
        read.assert_awaited_with(run_id, {"other"})
        missing = await client.get(f"/api/v1/runs/{uuid4()}{suffix}", headers=AUTH)
        assert denied.status_code == missing.status_code == 404
        assert denied.json() == missing.json() == {"code": "run_not_found"}
        read.side_effect = RunStoreError("private")
        unavailable = await client.get(path + suffix, headers=AUTH)
        assert unavailable.status_code == 503 and unavailable.json() == {
            "code": "run_store_unavailable"
        }
