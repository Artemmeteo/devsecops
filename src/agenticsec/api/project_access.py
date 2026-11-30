from typing import Annotated, cast

from fastapi import Depends, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from agenticsec.services.project_access import ProjectAccessError, ProjectUploadAuthorizer

from .project_schemas import ProjectApiError


def project_error(status: int, code: str, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(
        ProjectApiError(code=code).model_dump(), status_code=status, headers=headers
    )


def bearer_token(
    request: Request,
    credentials: Annotated[
        HTTPAuthorizationCredentials | None, Depends(HTTPBearer(auto_error=False))
    ],
) -> str | None:
    return (
        credentials.credentials
        if credentials and len(request.headers.getlist("authorization")) == 1
        else None
    )


BearerToken = Annotated[str | None, Depends(bearer_token)]


def allowed_projects(request: Request, token: BearerToken) -> frozenset[str]:
    authorizer = cast(ProjectUploadAuthorizer, request.app.state.project_authorizer)
    return authorizer.allowed_projects(token)


async def access_error_response(request: Request, exc: ProjectAccessError) -> JSONResponse:
    if exc.code == "invalid_token":
        return project_error(401, exc.code, {"WWW-Authenticate": "Bearer"})
    return project_error(403, exc.code)
