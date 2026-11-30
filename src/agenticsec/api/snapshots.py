import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Annotated, cast

from anyio import CancelScope
from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from agenticsec.project_inputs.ingest import SnapshotIngestService, SnapshotUpload
from agenticsec.project_inputs.limits import SnapshotUploadLimits
from agenticsec.project_inputs.store import SnapshotError, SnapshotRegistration
from agenticsec.project_inputs.upload_errors import SnapshotUploadError
from agenticsec.services.project_access import ProjectAccessError, ProjectUploadAuthorizer

from .project_schemas import ProjectApiError, SnapshotReceipt
from .snapshot_multipart import read_snapshot_multipart

router = APIRouter(tags=["snapshots"])
Bearer = Annotated[HTTPAuthorizationCredentials | None, Depends(HTTPBearer(auto_error=False))]


@dataclass(frozen=True)
class SnapshotUploads:
    service: SnapshotIngestService
    limits: SnapshotUploadLimits
    slots: asyncio.Semaphore
    executor: ThreadPoolExecutor

    async def ingest(self, upload: SnapshotUpload) -> SnapshotRegistration:
        worker = asyncio.get_running_loop().run_in_executor(
            self.executor, self.service.ingest, upload
        )
        try:
            return await asyncio.shield(worker)
        except asyncio.CancelledError:
            # The worker still owns the borrowed multipart streams and admission slot.
            with CancelScope(shield=True):
                while not worker.done():
                    try:
                        await asyncio.wait((worker,))
                    except asyncio.CancelledError:
                        continue
            if not worker.cancelled():
                worker.exception()
            raise


def _error(status: int, code: str, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(
        ProjectApiError(code=code).model_dump(), status_code=status, headers=headers
    )


@router.post(
    "/api/v1/projects/{project_id}/snapshots",
    status_code=201,
    response_model=SnapshotReceipt,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "multipart/form-data": {
                    "schema": {
                        "type": "object",
                        "required": ["archive", "metadata"],
                        "properties": {
                            "archive": {
                                "type": "string",
                                "format": "binary",
                                "description": "tar.gz",
                            },
                            "metadata": {
                                "type": "string",
                                "format": "binary",
                                "description": "UTF-8 JSON file",
                            },
                        },
                        "additionalProperties": {
                            "type": "string",
                            "format": "binary",
                            "description": "Named SBOM file",
                        },
                    }
                }
            },
        }
    },
    responses={
        200: {"model": SnapshotReceipt, "description": "Snapshot already registered"},
        **{
            status: {"model": ProjectApiError}
            for status in (400, 401, 403, 408, 413, 415, 422, 503)
        },
    },
)
async def register_snapshot(
    request: Request, response: Response, project_id: str, credentials: Bearer
) -> SnapshotReceipt | JSONResponse:
    authorizer = cast(ProjectUploadAuthorizer | None, request.app.state.project_upload_authorizer)
    if authorizer is None:
        return _error(503, "snapshot_ingest_unavailable")
    try:
        token = (
            credentials.credentials
            if credentials and len(request.headers.getlist("authorization")) == 1
            else None
        )
        authorizer.authorize(project_id, token)
    except ProjectAccessError as exc:
        if exc.code == "invalid_token":
            return _error(401, exc.code, {"WWW-Authenticate": "Bearer"})
        return _error(403, exc.code)

    uploads = cast(SnapshotUploads | None, request.app.state.snapshot_uploads)
    if uploads is None:
        return _error(503, "snapshot_ingest_unavailable")
    if uploads.slots.locked():
        return _error(503, "snapshot_ingest_overloaded", {"Retry-After": "1"})
    async with uploads.slots:
        media_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
        if media_type != "multipart/form-data":
            return _error(415, "unsupported_media_type")
        try:
            async with read_snapshot_multipart(request, project_id, uploads.limits) as upload:
                registration = await uploads.ingest(upload)
        except SnapshotUploadError as exc:
            status = {"invalid_multipart": 400, "upload_timeout": 408, "upload_limit_exceeded": 413}
            return _error(status.get(exc.code, 422), exc.code)
        except OSError, SnapshotError:
            return _error(503, "snapshot_ingest_unavailable")

    response.status_code = 201 if registration.created else 200
    return SnapshotReceipt(snapshot_id=registration.snapshot_id, revision=upload.revision)
