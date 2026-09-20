from typing import cast

from fastapi import Request

from agenticsec.config import Settings
from agenticsec.db import DatabasePool


def get_database_pool(request: Request) -> DatabasePool:
    return cast(DatabasePool, request.app.state.database_pool)


def get_settings(request: Request) -> Settings:
    return cast(Settings, request.app.state.settings)
