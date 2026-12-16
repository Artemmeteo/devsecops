import os
from typing import Annotated, Literal, Self

from pydantic import Field, SecretStr, model_validator

from project_review.application.batching import CONTEXT_DEFAULT_OUTPUT_TOKENS
from project_review.models import ModelId, ReviewModel, Version

type ProviderName = Literal["openrouter", "education_gateway"]
Endpoint = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*$")]
MAX_OUTPUT_TOKENS = 8192


class RoleModelSettings(ReviewModel):
    provider: ProviderName
    model_id: ModelId
    prompt_version: Version
    allowed_endpoints: tuple[Endpoint, ...] = ()
    reasoning_effort: Literal["medium"] | None = None
    max_output_tokens: int = Field(default=2048, gt=0, le=MAX_OUTPUT_TOKENS)

    def for_context_role(self) -> Self:
        if "max_output_tokens" in self.model_fields_set:
            return self
        return self.model_copy(update={"max_output_tokens": CONTEXT_DEFAULT_OUTPUT_TOKENS})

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


class ReviewModelSettings(ReviewModel):
    evidence: RoleModelSettings
    recommendations: RoleModelSettings

    def api_keys(self) -> dict[ProviderName, SecretStr]:
        keys: dict[ProviderName, SecretStr] = {}
        for provider in (self.evidence.provider, self.recommendations.provider):
            if provider not in keys:
                value = os.environ.get(f"{provider.upper()}_API_KEY", "").strip()
                if not value or not value.isascii() or not value.isprintable():
                    raise ValueError(f"{provider}_api_key_required")
                keys[provider] = SecretStr(value)
        return keys


ProjectId = Annotated[str, Field(min_length=1, max_length=256)]


class ReviewWorkerSettings(ReviewModel):
    models: ReviewModelSettings
    allowed_projects: frozenset[ProjectId] = frozenset()
    max_groups: int = Field(default=20, ge=0, le=20)

    @model_validator(mode="after")
    def validate_report_providers(self) -> Self:
        if any(
            role.provider != "openrouter"
            for role in (self.models.evidence, self.models.recommendations)
        ):
            raise ValueError("review_worker_requires_openrouter")
        return self
