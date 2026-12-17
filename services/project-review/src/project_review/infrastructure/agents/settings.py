import os
from typing import Annotated, Literal, Self

from pydantic import (
    Field,
    SecretStr,
    TypeAdapter,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_validator,
)
from pydantic_core import PydanticCustomError

from project_review.application.batching import CONTEXT_DEFAULT_OUTPUT_TOKENS
from project_review.models import ModelId, ReviewModel, Version

type ProviderName = Literal["openrouter", "education_gateway"]
_PROVIDER_NAME = TypeAdapter(ProviderName, config=ReviewModel.model_config)
Endpoint = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*$")]
MAX_OUTPUT_TOKENS = 8192


class _RoleModelParameters(ReviewModel):
    model_id: ModelId
    prompt_version: Version
    allowed_endpoints: tuple[Endpoint, ...] = ()
    reasoning_effort: Literal["medium"] | None = None
    max_output_tokens: int = Field(
        default=CONTEXT_DEFAULT_OUTPUT_TOKENS, gt=0, le=MAX_OUTPUT_TOKENS
    )

    @field_validator("allowed_endpoints", mode="before")
    @classmethod
    def parse_endpoint_array(cls, value: object, info: ValidationInfo) -> object:
        # The worker's key check exposes JSON arrays as Python lists before field validation.
        if info.mode == "json" and isinstance(value, list):
            return tuple(value)
        return value


class RoleModelSettings(_RoleModelParameters):
    provider: ProviderName

    @model_validator(mode="after")
    def validate_routing(self) -> Self:
        if self.provider == "openrouter":
            vendor, _, model = self.model_id.partition("/")
            if not model or "/" in model or ":" in vendor or vendor.lower() == "openrouter":
                raise ValueError("explicit_vendor_model_required")
            if not self.allowed_endpoints:
                raise ValueError("openrouter_endpoints_required")
            if self.reasoning_effort is not None:
                raise ValueError("reasoning_requires_education_gateway")
        elif self.allowed_endpoints:
            raise ValueError("endpoints_require_openrouter")
        return self


def require_provider_api_key(provider: ProviderName, key: SecretStr | None) -> SecretStr:
    value = key.get_secret_value().strip() if key is not None else ""
    if not value or not value.isascii() or not value.isprintable():
        raise ValueError(f"{provider}_api_key_required")
    return SecretStr(value)


class ReviewModelSettings(ReviewModel):
    evidence: RoleModelSettings
    recommendations: RoleModelSettings

    def api_keys(self) -> dict[ProviderName, SecretStr]:
        keys: dict[ProviderName, SecretStr] = {}
        for provider in (self.evidence.provider, self.recommendations.provider):
            if provider not in keys:
                key = SecretStr(os.environ.get(f"{provider.upper()}_API_KEY", ""))
                keys[provider] = require_provider_api_key(provider, key)
        return keys


ProjectId = Annotated[str, Field(min_length=1, max_length=256)]


class _ReviewWorkerLimits(ReviewModel):
    max_groups: int = Field(default=20, ge=0, le=20)


class ReviewWorkerSettings(_ReviewWorkerLimits):
    models: ReviewModelSettings

    @model_validator(mode="after")
    def validate_shared_provider(self) -> Self:
        if self.models.evidence.provider != self.models.recommendations.provider:
            raise PydanticCustomError(
                "review_worker_provider_mismatch", "Both review roles must use the same provider"
            )
        return self


class _ProviderProfile(ReviewModel):
    evidence: _RoleModelParameters
    recommendations: _RoleModelParameters

    def resolve(self, provider: ProviderName) -> ReviewModelSettings:
        return ReviewModelSettings.model_validate(
            {
                "evidence": self.evidence.model_dump() | {"provider": provider},
                "recommendations": self.recommendations.model_dump() | {"provider": provider},
            }
        )


class _ReviewWorkerConfig(_ReviewWorkerLimits):
    models: ReviewModelSettings | None = None
    providers: dict[ProviderName, _ProviderProfile] | None = None

    @model_validator(mode="before")
    @classmethod
    def reject_conflicting_model_config(cls, data: object) -> object:
        if isinstance(data, dict) and "models" in data and "providers" in data:
            raise PydanticCustomError(
                "review_worker_conflicting_model_config", "Specify either models or providers"
            )
        return data


def resolve_review_worker_settings(
    raw_json: str, selected_provider: ProviderName
) -> ReviewWorkerSettings:
    """Validate the worker configuration and select both roles for the given gateway."""
    try:
        provider = _PROVIDER_NAME.validate_python(selected_provider)
    except ValidationError:
        raise ValueError("review_worker_invalid_provider") from None

    config = _ReviewWorkerConfig.model_validate_json(raw_json)
    if config.models is not None:
        settings = ReviewWorkerSettings(models=config.models, max_groups=config.max_groups)
        if settings.models.evidence.provider != provider:
            raise ValueError("review_worker_provider_mismatch")
        return settings

    if config.providers is None:
        raise ValueError("review_worker_models_or_providers_required")
    if provider not in config.providers:
        raise ValueError("review_worker_provider_profile_missing")
    models = {name: profile.resolve(name) for name, profile in config.providers.items()}
    return ReviewWorkerSettings(models=models[provider], max_groups=config.max_groups)
