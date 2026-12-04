import re
from typing import Annotated, cast
from uuid import UUID

from fastapi import APIRouter, Depends, Path, Request, Response
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from starlette.requests import ClientDisconnect

from agenticsec.project_inputs.store import SnapshotError, SnapshotNotFoundError
from agenticsec.project_runs.port import RunStoreError
from agenticsec.project_runs.queries import RunQueries, RunReportProjection
from agenticsec.project_runs.submission import IdempotencyConflictError, RunAdmissionFullError
from agenticsec.services.project_access import ProjectAccessError
from agenticsec.services.project_runs import ProfileNotFoundError, ProjectRuns

from .project_access import allowed_projects, project_error
from .project_schemas import (
    CreateRunRequest,
    ExecutionCoverage,
    ProjectApiError,
    RunAccepted,
    RunCoverageResponse,
    RunReportResponse,
    RunStatusResponse,
)

router = APIRouter(tags=["project runs"])
AllowedProjects = Annotated[frozenset[str], Depends(allowed_projects)]
_KEY_PATTERN = r"^[!-~]{1,128}$"
_MAX_BODY_BYTES = 64 * 1024
_RETRY = {"Retry-After": "1"}


def _errors(*statuses: int) -> dict[int, dict[str, type[ProjectApiError]]]:
    return {status: {"model": ProjectApiError} for status in statuses}


@router.post(
    "/api/v1/projects/{project_id}/runs",
    status_code=202,
    response_model=RunAccepted,
    responses=_errors(400, 401, 403, 404, 409, 413, 415, 422, 503),
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": CreateRunRequest.model_json_schema()}},
        },
        "parameters": [
            {
                "in": "header",
                "name": "Idempotency-Key",
                "required": True,
                "schema": {"type": "string", "pattern": _KEY_PATTERN, "maxLength": 128},
            }
        ],
    },
)
async def create_run(
    project_id: str, request: Request, response: Response, projects: AllowedProjects
) -> RunAccepted | JSONResponse:
    if project_id not in projects:
        raise ProjectAccessError("project_access_denied")
    keys = request.headers.getlist("idempotency-key")
    if len(keys) != 1 or not re.fullmatch(_KEY_PATTERN, keys[0]):
        return project_error(400, "invalid_idempotency_key")
    if (
        request.headers.get("content-type", "").partition(";")[0].strip().lower()
        != "application/json"
    ):
        return project_error(415, "unsupported_media_type")
    service = cast(ProjectRuns | None, request.app.state.project_runs)
    if service is None:
        return project_error(503, "run_store_unavailable", _RETRY)

    body = bytearray()
    try:
        async for chunk in request.stream():
            if len(body) + len(chunk) > _MAX_BODY_BYTES:
                return project_error(413, "request_too_large")
            body.extend(chunk)
        dto = CreateRunRequest.model_validate_json(body)
    except ClientDisconnect:
        return project_error(400, "incomplete_request")
    except ValidationError:
        return project_error(422, "invalid_run_request")
    try:
        receipt = await service.create(project_id, dto, keys[0])
    except IdempotencyConflictError:
        return project_error(409, "idempotency_conflict")
    except RunAdmissionFullError:
        return project_error(503, "run_admission_full", _RETRY)
    except RunStoreError:
        return project_error(503, "run_store_unavailable", _RETRY)
    except ProfileNotFoundError:
        return project_error(404, "profile_not_found")
    except SnapshotNotFoundError:
        return project_error(404, "snapshot_not_found")
    except SnapshotError, OSError:
        return project_error(503, "snapshot_unavailable", _RETRY)

    response.headers["Location"] = request.url_for(
        "get_run_status", run_id=str(receipt.run_id)
    ).path
    return RunAccepted(run_id=receipt.run_id, status=receipt.initial_status)


def _run_id(run_id: Annotated[str, Path(json_schema_extra={"format": "uuid"})]) -> UUID | None:
    try:
        return UUID(run_id)
    except ValueError:
        return None


RunId = Annotated[UUID | None, Depends(_run_id)]


@router.get(
    "/api/v1/runs/{run_id}", response_model=RunStatusResponse, responses=_errors(401, 404, 503)
)
async def get_run_status(
    request: Request, projects: AllowedProjects, run_id: RunId
) -> RunStatusResponse | JSONResponse:
    if run_id is None:
        return project_error(404, "run_not_found")
    queries = cast(RunQueries | None, request.app.state.run_queries)
    if queries is None:
        return project_error(503, "run_store_unavailable", _RETRY)
    try:
        status = await queries.get_status(run_id, projects)
    except RunStoreError:
        return project_error(503, "run_store_unavailable", _RETRY)
    if status is None:
        return project_error(404, "run_not_found")
    return RunStatusResponse.model_validate(status, from_attributes=True)


async def _ready_report(
    request: Request, projects: AllowedProjects, run_id: RunId
) -> RunReportProjection | JSONResponse:
    if run_id is None:
        return project_error(404, "run_not_found")
    queries = cast(RunQueries | None, request.app.state.run_queries)
    if queries is None:
        return project_error(503, "run_store_unavailable", _RETRY)
    try:
        report = await queries.get_report(run_id, projects)
    except RunStoreError:
        return project_error(503, "run_store_unavailable", _RETRY)
    if report is None:
        return project_error(404, "run_not_found")
    if report == "not_ready":
        return project_error(409, "report_not_ready")
    return report


ReadyReport = Annotated[RunReportProjection | JSONResponse, Depends(_ready_report)]


@router.get(
    "/api/v1/runs/{run_id}/report",
    response_model=RunReportResponse,
    responses=_errors(401, 404, 409, 503),
)
async def get_run_report(report: ReadyReport) -> RunReportResponse | JSONResponse:
    if isinstance(report, JSONResponse):
        return report
    return RunReportResponse.model_validate(report, from_attributes=True)


@router.get(
    "/api/v1/runs/{run_id}/report/coverage",
    response_model=RunCoverageResponse,
    responses=_errors(401, 404, 409, 503),
)
async def get_run_coverage(report: ReadyReport) -> RunCoverageResponse | JSONResponse:
    if isinstance(report, JSONResponse):
        return report
    return RunCoverageResponse(
        run_id=report.run_id,
        snapshot_id=report.snapshot_id,
        results=tuple(
            ExecutionCoverage(
                execution_id=result.execution_id,
                result_id=result.result_id,
                coverage_detail=result.coverage_detail,
            )
            for result in report.results
        ),
    )
