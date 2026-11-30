from enum import StrEnum
from pathlib import Path
from typing import Self

from pydantic import Field, PostgresDsn, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from agenticsec.project_inputs.limits import SnapshotUploadLimits
from agenticsec.services.project_access import ProjectUploadGrant


class Environment(StrEnum):
    development = "development"
    test = "test"
    staging = "staging"
    production = "production"


class LogLevel(StrEnum):
    debug = "DEBUG"
    info = "INFO"
    warning = "WARNING"
    error = "ERROR"
    critical = "CRITICAL"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_prefix="AGENTICSEC_",
        env_nested_delimiter="__",
        extra="ignore",
        hide_input_in_errors=True,
        validate_default=True,
    )

    app_name: str = "AgenticSec"
    environment: Environment = Environment.development
    log_level: LogLevel = LogLevel.info
    database_dsn: PostgresDsn
    database_pool_min_size: int = Field(default=0, ge=0)
    database_pool_max_size: int = Field(default=10, ge=1)
    database_command_timeout_seconds: float = Field(default=5.0, gt=0, le=30)
    health_check_timeout_seconds: float = Field(default=3.0, gt=0, le=30)
    snapshot_root: Path | None = None
    snapshot_upload_limits: SnapshotUploadLimits = Field(default_factory=SnapshotUploadLimits)
    snapshot_upload_grants: tuple[ProjectUploadGrant, ...] = ()

    @model_validator(mode="after")
    def validate_pool_bounds(self) -> Self:
        if self.database_pool_min_size > self.database_pool_max_size:
            raise ValueError("Minimum pool size cannot exceed maximum pool size")
        return self
