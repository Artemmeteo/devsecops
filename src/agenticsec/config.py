from datetime import timedelta
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Self

from pydantic import AmqpDsn, BaseModel, ConfigDict, Field, HttpUrl, PostgresDsn, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from agenticsec.project_inputs.limits import SnapshotUploadLimits
from agenticsec.project_runs.foundation_profile import FOUNDATION_SMOKE
from agenticsec.project_runs.jobs import WorkerPool
from agenticsec.project_runs.profiles import AnalyzerProfile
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


type IntervalSeconds = Annotated[float, Field(gt=0, le=3600)]


class RabbitSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="AGENTICSEC_PROJECT_RABBITMQ_",
        env_file=".env",
        extra="ignore",
        hide_input_in_errors=True,
        allow_inf_nan=False,
    )
    url: AmqpDsn = Field(repr=False)
    management_url: HttpUrl | None = Field(default=None, repr=False)
    queue_max_length: int = Field(default=1000, ge=1, le=2**31 - 1)
    delivery_limit: int = Field(default=3, ge=1, le=2**31 - 1)
    queue_ttl_ms: int = Field(default=60000, ge=1, le=2**31 - 1)
    prefetch: int = Field(default=1, ge=1, le=65535)
    max_message_bytes: int = Field(default=4096, ge=128, le=65536)
    confirm_timeout: IntervalSeconds = 5
    requeue_delay: IntervalSeconds = 1
    max_attempts: int = Field(default=3, ge=1, le=2**31 - 1)

    @model_validator(mode="after")
    def validate_addresses(self) -> Self:
        if self.url.host is None:
            raise ValueError("rabbitmq_host_required")
        management = self.management_url
        if management is not None and (
            management.username is not None
            or management.password is not None
            or management.path not in (None, "/")
            or management.query is not None
            or management.fragment is not None
        ):
            raise ValueError("rabbitmq_management_origin_required")
        return self


class ProjectPipelineSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    code_capacity: int = Field(default=1000, ge=0, le=2**31 - 1)
    config_capacity: int = Field(default=1000, ge=0, le=2**31 - 1)
    secret_capacity: int = Field(default=0, ge=0, le=2**31 - 1)
    dependencies_capacity: int = Field(default=0, ge=0, le=2**31 - 1)
    image_capacity: int = Field(default=0, ge=0, le=2**31 - 1)
    dispatch_timeout_seconds: IntervalSeconds = 60
    execution_lease_seconds: IntervalSeconds = 30
    renew_interval_seconds: IntervalSeconds = 5
    outbox_lease_seconds: IntervalSeconds = 20
    retry_delay_seconds: IntervalSeconds = 1
    startup_timeout_seconds: IntervalSeconds = 30
    shutdown_grace_seconds: Annotated[float, Field(gt=0, le=60)] = 10

    @model_validator(mode="after")
    def validate_renewal(self) -> Self:
        if self.renew_interval_seconds >= self.execution_lease_seconds:
            raise ValueError("renewal_interval_must_be_shorter_than_execution_lease")
        return self

    @property
    def dispatch_timeout(self) -> timedelta:
        return timedelta(seconds=self.dispatch_timeout_seconds)

    @property
    def pool_limits(self) -> dict[WorkerPool, int]:
        return {
            WorkerPool.code: self.code_capacity,
            WorkerPool.config: self.config_capacity,
            WorkerPool.secret: self.secret_capacity,
            WorkerPool.dependencies: self.dependencies_capacity,
            WorkerPool.image: self.image_capacity,
        }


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
    foundation_smoke_enabled: bool = False
    project_pipeline: ProjectPipelineSettings = Field(default_factory=ProjectPipelineSettings)

    @property
    def snapshot_project_ids(self) -> frozenset[str]:
        return frozenset(grant.project_id for grant in self.snapshot_upload_grants)

    @property
    def project_run_profiles(self) -> tuple[AnalyzerProfile, ...]:
        if self.environment == Environment.development and self.foundation_smoke_enabled:
            return (FOUNDATION_SMOKE,)
        return ()

    @model_validator(mode="after")
    def validate_pool_bounds(self) -> Self:
        if self.database_pool_min_size > self.database_pool_max_size:
            raise ValueError("Minimum pool size cannot exceed maximum pool size")
        return self
