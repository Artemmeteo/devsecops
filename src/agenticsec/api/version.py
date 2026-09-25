from typing import Annotated

from fastapi import APIRouter, Depends

from agenticsec import __version__
from agenticsec.config import Settings
from agenticsec.dependencies import get_settings
from agenticsec.schemas import VersionResponse

router = APIRouter(prefix="/api/v1", tags=["metadata"])
SettingsDependency = Annotated[Settings, Depends(get_settings)]


@router.get("/version", response_model=VersionResponse, summary="Application version")
async def version(settings: SettingsDependency) -> VersionResponse:
    """Return the application name and the installed package version."""
    return VersionResponse(application=settings.app_name, version=__version__)
