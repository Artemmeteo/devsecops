from enum import StrEnum
from typing import Self

from pydantic import Field, PostgresDsn, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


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
        extra="ignore",
        validate_default=True,
    )

    app_name: str = "AgenticSec"
    environment: Environment = Environment.development
    log_level: LogLevel = LogLevel.info
    database_dsn: PostgresDsn = PostgresDsn(
        "postgresql://agenticsec:agenticsec@localhost:5432/agenticsec"
    )
    database_pool_min_size: int = Field(default=0, ge=0)
    database_pool_max_size: int = Field(default=10, ge=1)
    database_command_timeout_seconds: float = Field(default=5.0, gt=0, le=30)
    health_check_timeout_seconds: float = Field(default=3.0, gt=0, le=30)

    @model_validator(mode="after")
    def validate_pool_bounds(self) -> Self:
        if self.database_pool_min_size > self.database_pool_max_size:
            raise ValueError("Минимальный размер пула не может превышать максимальный")
        return self
