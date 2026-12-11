from datetime import timedelta
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Literal, Self
from urllib.parse import urlsplit

from pydantic import (
    AfterValidator,
    AmqpDsn,
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    PostgresDsn,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict

from agenticsec.infrastructure.analyzers.cli import CliLimits
from agenticsec.infrastructure.analyzers.workspace import WorkspaceLimits
from agenticsec.project_inputs.limits import SnapshotUploadLimits
from agenticsec.project_inputs.models import Digest
from agenticsec.project_runs.foundation_profile import FOUNDATION_SMOKE
from agenticsec.project_runs.jobs import WorkerPool
from agenticsec.project_runs.profiles import AnalyzerProfile, ProfileRef
from agenticsec.project_runs.project_analysis_profile import PROJECT_ANALYSIS
from agenticsec.project_runs.project_pilot_profile import (
    BETTERLEAKS_RULES_VERSION,
    BETTERLEAKS_VERSION,
    PROJECT_PILOT,
)
from agenticsec.project_runs.semgrep_profile import CODE_PILOT
from agenticsec.project_runs.supply_chain_profile import SUPPLY_CHAIN_PILOT
from agenticsec.project_runs.trivy_profile import CONFIG_PILOT
from agenticsec.services.project_access import ProjectUploadGrant

_PROJECT_PROFILES = {
    (profile.profile_id, profile.profile_version): profile
    for profile in (
        FOUNDATION_SMOKE,
        CODE_PILOT,
        CONFIG_PILOT,
        SUPPLY_CHAIN_PILOT,
        PROJECT_PILOT,
        PROJECT_ANALYSIS,
    )
}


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


def _absolute_path(path: Path) -> Path:
    if not path.is_absolute() or "\0" in str(path):
        raise ValueError("absolute_path_required")
    return path


AbsolutePath = Annotated[Path, AfterValidator(_absolute_path)]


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


# Environment variables supply strings. Keep the adapter's model constraints.
class _SemgrepCliLimits(CliLimits):
    model_config = ConfigDict(strict=False)


class _SemgrepWorkspaceLimits(WorkspaceLimits):
    model_config = ConfigDict(strict=False)


class SemgrepSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    cli_path: AbsolutePath
    staging_root: AbsolutePath
    bundle_root: Path | None = None
    cli_limits: _SemgrepCliLimits = Field(default_factory=_SemgrepCliLimits)
    workspace_limits: _SemgrepWorkspaceLimits = Field(default_factory=_SemgrepWorkspaceLimits)

    @field_validator("bundle_root", mode="before")
    @classmethod
    def empty_bundle_root_uses_default(cls, value: object) -> object:
        return None if value == "" else value


class BetterleaksSettings(BaseModel):
    model_config = ConfigDict(
        extra="forbid", hide_input_in_errors=True, validation_error_cause=False
    )

    origin: HttpUrl = Field(repr=False)
    client_timeout_seconds: IntervalSeconds = 125
    expected_engine_version: Annotated[
        str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
    ] = BETTERLEAKS_VERSION
    expected_rules_version: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")] = (
        BETTERLEAKS_RULES_VERSION
    )

    @field_validator("origin", mode="before")
    @classmethod
    def require_http_origin(cls, value: str | HttpUrl) -> str:
        raw = str(value)
        if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in raw) or any(
            c in raw for c in "?#\\"
        ):
            raise ValueError("betterleaks_http_origin_required")
        try:
            url = urlsplit(raw)
        except ValueError:
            raise ValueError("betterleaks_http_origin_required") from None
        if (
            url.scheme not in {"http", "https"}
            or not url.netloc
            or "@" in url.netloc
            or (url.path not in {"", "/"})
        ):
            raise ValueError("betterleaks_http_origin_required")
        return raw


class TrivyConfigSettings(BaseModel):
    """Worker resources. Presence of these settings enables consumption."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True, allow_inf_nan=False)

    executable: AbsolutePath
    staging_root: AbsolutePath
    sandbox_executable: AbsolutePath = Path("/opt/agenticsec/bin/trivy-offline")
    timeout_seconds: IntervalSeconds = 60
    max_stdout_bytes: int = Field(default=4 * 1024**2, gt=0)
    max_stderr_bytes: int = Field(default=256 * 1024, gt=0)


class SupplyChainCliLimits(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True, allow_inf_nan=False)

    timeout_seconds: IntervalSeconds
    max_stdout_bytes: int = Field(ge=0)
    max_stderr_bytes: int = Field(ge=0)


class SupplyChainRuntimeSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    workspace: AbsolutePath
    scratch_root: AbsolutePath
    max_scratch_bytes: int = Field(gt=0)
    binary_dir: AbsolutePath
    launcher: AbsolutePath
    launcher_sha256: Digest
    database_root: AbsolutePath
    database_manifest_sha256: Digest
    max_age: timedelta = Field(gt=timedelta(0), le=timedelta(days=5))
    limits: SupplyChainCliLimits


class SupplyChainDependenciesSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    runtime: SupplyChainRuntimeSettings
    workspace_limits: WorkspaceLimits = Field(default_factory=WorkspaceLimits)


class SupplyChainRegistryGrant(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    project_id: str = Field(min_length=1, max_length=256)
    registry: str = Field(min_length=1, max_length=260)
    repository_prefix: str = Field(min_length=1, max_length=255)


class SupplyChainImageTransferLimits(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    download_timeout_seconds: IntervalSeconds | None = None
    max_workspace_bytes: int = Field(default=5 * 1024**3, gt=0)
    max_metadata_bytes: int = Field(default=4 * 1024**2, gt=0)
    max_descriptors: int = Field(default=256, gt=0)
    max_layer_bytes: int = Field(default=1024**3, gt=0)
    max_total_layer_bytes: int = Field(default=4 * 1024**3, gt=0)


class SupplyChainImageSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    runtime: SupplyChainRuntimeSettings
    authfile: AbsolutePath = Field(repr=False)
    registry_grants: tuple[SupplyChainRegistryGrant, ...] = Field(default=(), repr=False)
    transfer_limits: SupplyChainImageTransferLimits = Field(
        default_factory=SupplyChainImageTransferLimits
    )


ReviewRouteFilter = Annotated[
    str, Field(pattern=r"^[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*$")
]


class ProjectReviewExcerptGrant(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    project_id: str = Field(min_length=1, max_length=256)
    provider: Literal["openrouter"]
    model_id: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*/[a-zA-Z0-9][a-zA-Z0-9_.-]*$")
    allowed_endpoints: tuple[ReviewRouteFilter, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_grant(self) -> Self:
        if not self.project_id.strip():
            raise ValueError("review_excerpt_project_required")
        if self.model_id.partition("/")[0].lower() == "openrouter":
            raise ValueError("review_excerpt_requires_explicit_model")
        return self

    def permits(self, provider: str, model_id: str, endpoints: tuple[str, ...]) -> bool:
        # A filter covers itself and eligible descendants, never its parent.
        return (
            bool(endpoints)
            and (provider, model_id) == (self.provider, self.model_id)
            and all(
                any(
                    endpoint == allowed or endpoint.startswith(allowed + "/")
                    for allowed in self.allowed_endpoints
                )
                for endpoint in endpoints
            )
        )


class ProjectReviewSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    workflow_version: int = Field(default=1, gt=0)
    max_pending_reviews: int = Field(default=32, gt=0)
    dispatch_timeout_seconds: IntervalSeconds = 60
    outbox_lease_seconds: IntervalSeconds = 20
    execution_lease_seconds: IntervalSeconds = 30
    renew_interval_seconds: IntervalSeconds = 5
    execution_timeout_seconds: IntervalSeconds = 120
    max_attempts: int = Field(default=3, ge=1, le=2**31 - 1)
    excerpt_grants: tuple[ProjectReviewExcerptGrant, ...] = ()

    @property
    def excerpt_project_ids(self) -> frozenset[str]:
        return frozenset(grant.project_id for grant in self.excerpt_grants)

    @model_validator(mode="after")
    def validate_review_settings(self) -> Self:
        if self.renew_interval_seconds >= self.execution_lease_seconds:
            raise ValueError("renewal_interval_must_be_shorter_than_execution_lease")
        if len(self.excerpt_project_ids) != len(self.excerpt_grants):
            raise ValueError("duplicate_review_excerpt_project")
        return self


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
    enabled_project_profiles: tuple[ProfileRef, ...] = ()
    supply_chain_dependencies: SupplyChainDependenciesSettings | None = None
    supply_chain_image: SupplyChainImageSettings | None = None
    project_pipeline: ProjectPipelineSettings = Field(default_factory=ProjectPipelineSettings)
    project_demo_enabled: bool = False
    project_review: ProjectReviewSettings | None = None
    betterleaks: BetterleaksSettings | None = None
    semgrep: SemgrepSettings | None = None
    trivy_config: TrivyConfigSettings | None = None

    @property
    def snapshot_project_ids(self) -> frozenset[str]:
        return frozenset(grant.project_id for grant in self.snapshot_upload_grants)

    @property
    def project_run_profiles(self) -> tuple[AnalyzerProfile, ...]:
        profiles = tuple(
            _PROJECT_PROFILES[ref.profile_id, ref.profile_version]
            for ref in self.enabled_project_profiles
        )
        if (
            self.environment == Environment.development
            and self.foundation_smoke_enabled
            and FOUNDATION_SMOKE not in profiles
        ):
            return (*profiles, FOUNDATION_SMOKE)
        return profiles

    @model_validator(mode="after")
    def validate_project_profiles(self) -> Self:
        seen: set[tuple[str, int]] = set()
        for ref in self.enabled_project_profiles:
            key = (ref.profile_id, ref.profile_version)
            if key in seen:
                raise ValueError(
                    f"Duplicate project profile '{ref.profile_id}' v{ref.profile_version}"
                )
            if key not in _PROJECT_PROFILES:
                raise ValueError(
                    f"Unknown project profile '{ref.profile_id}' v{ref.profile_version}"
                )
            if (
                _PROJECT_PROFILES[key] is FOUNDATION_SMOKE
                and self.environment != Environment.development
            ):
                raise ValueError("foundation-smoke requires development")
            seen.add(key)
        return self

    @model_validator(mode="after")
    def validate_pool_bounds(self) -> Self:
        if self.database_pool_min_size > self.database_pool_max_size:
            raise ValueError("Minimum pool size cannot exceed maximum pool size")
        return self
