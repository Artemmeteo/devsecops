from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel

from agenticsec.config import Settings
from agenticsec.dependencies import get_settings

DEMO_DIRECTORY = Path(__file__).resolve().parents[1] / "ui" / "project_demo"
_CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

router = APIRouter(prefix="/demo", include_in_schema=False)


class ProjectDemoConfig(BaseModel):
    review_enabled: bool
    max_archive_bytes: int
    max_body_bytes: int
    max_metadata_bytes: int
    max_tar_bytes: int
    max_snapshot_bytes: int
    max_file_bytes: int
    max_files: int
    max_tar_entries: int


@router.get("", response_class=FileResponse)
async def get_demo_page() -> FileResponse:
    return FileResponse(
        DEMO_DIRECTORY / "index.html",
        media_type="text/html",
        headers={
            "Cache-Control": "no-store",
            "Content-Security-Policy": _CONTENT_SECURITY_POLICY,
        },
    )


@router.get("/config")
async def get_demo_config(
    response: Response, settings: Annotated[Settings, Depends(get_settings)]
) -> ProjectDemoConfig:
    response.headers["Cache-Control"] = "no-store"
    limits = settings.snapshot_upload_limits
    return ProjectDemoConfig(
        review_enabled=settings.project_review is not None,
        max_archive_bytes=limits.max_archive_bytes,
        max_body_bytes=limits.max_body_bytes,
        max_metadata_bytes=limits.max_metadata_bytes,
        max_tar_bytes=limits.max_tar_bytes,
        max_snapshot_bytes=limits.max_snapshot_bytes,
        max_file_bytes=limits.max_file_bytes,
        max_files=limits.max_files,
        max_tar_entries=limits.max_tar_entries,
    )
