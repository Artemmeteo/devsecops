from typing import Annotated, cast
from uuid import UUID

from fastapi import APIRouter, Depends, Path, Request, Response
from fastapi.responses import JSONResponse
from project_review.application.ports import ReviewReportUnavailableError
from starlette.requests import ClientDisconnect

from agenticsec.application.ports.project_review import (
    ReviewAdmissionFullError,
    ReviewIdempotencyConflictError,
    ReviewStoreError,
)
from agenticsec.services.project_reviews import (
    ProjectReviews,
    ReviewNotFoundError,
    ReviewRunNotFoundError,
    ReviewRunNotReadyError,
)

from .project_access import allowed_projects, project_error
from .project_requests import IDEMPOTENCY_KEY_PARAMETER, read_idempotency_key
from .project_review_schemas import ReviewAccepted, ReviewStatusResponse
from .project_schemas import ProjectApiError

router = APIRouter(tags=["project reviews"])
AllowedProjects = Annotated[frozenset[str], Depends(allowed_projects)]
PathId = Annotated[str, Path(json_schema_extra={"format": "uuid"})]
_RETRY = {"Retry-After": "1"}


@router.post(
    "/api/v1/runs/{run_id}/reviews",
    status_code=202,
    response_model=ReviewAccepted,
    responses={status: {"model": ProjectApiError} for status in (400, 401, 403, 404, 409, 503)},
    openapi_extra={"parameters": [IDEMPOTENCY_KEY_PARAMETER]},
)
async def create_review(
    run_id: PathId, request: Request, response: Response, projects: AllowedProjects
) -> ReviewAccepted | JSONResponse:
    try:
        parsed_id = UUID(run_id)
    except ValueError:
        return project_error(404, "run_not_found")
    key = read_idempotency_key(request.headers)
    if key is None:
        return project_error(400, "invalid_idempotency_key")
    try:
        async for chunk in request.stream():
            if chunk:
                return project_error(400, "unexpected_request_body")
    except ClientDisconnect:
        return project_error(400, "incomplete_request")

    service = cast(ProjectReviews | None, request.app.state.project_reviews)
    if service is None:
        return project_error(503, "review_store_unavailable", _RETRY)
    try:
        receipt = await service.create(parsed_id, projects, key)
    except ReviewRunNotFoundError:
        return project_error(404, "run_not_found")
    except ReviewRunNotReadyError:
        return project_error(409, "report_not_ready")
    except ReviewIdempotencyConflictError:
        return project_error(409, "idempotency_conflict")
    except ReviewAdmissionFullError:
        return project_error(503, "review_admission_full", _RETRY)
    except ReviewStoreError, ReviewReportUnavailableError:
        return project_error(503, "review_store_unavailable", _RETRY)

    response.headers["Location"] = request.url_for(
        "get_review_status", review_id=str(receipt.review_id)
    ).path
    return ReviewAccepted(review_id=receipt.review_id, status=receipt.status)


@router.get(
    "/api/v1/reviews/{review_id}",
    response_model=ReviewStatusResponse,
    responses={status: {"model": ProjectApiError} for status in (401, 403, 404, 503)},
)
async def get_review_status(
    review_id: PathId, request: Request, projects: AllowedProjects
) -> ReviewStatusResponse | JSONResponse:
    try:
        parsed_id = UUID(review_id)
    except ValueError:
        return project_error(404, "review_not_found")
    service = cast(ProjectReviews | None, request.app.state.project_reviews)
    if service is None:
        return project_error(503, "review_store_unavailable", _RETRY)
    try:
        review = await service.get(parsed_id, projects)
    except ReviewNotFoundError:
        return project_error(404, "review_not_found")
    except ReviewStoreError:
        return project_error(503, "review_store_unavailable", _RETRY)

    return ReviewStatusResponse(
        review_id=review.review_id,
        run_id=review.scan.run_id,
        snapshot_id=review.scan.snapshot_id,
        workflow_version=review.workflow_version,
        status=review.status,
        result=review.result if review.status == "finished" else None,
        error_code=review.error_code if review.status == "failed" else None,
    )
