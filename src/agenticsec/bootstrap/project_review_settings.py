from project_review.infrastructure.agents.settings import ProviderName, require_provider_api_key
from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class ReviewWorkerEnv(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        hide_input_in_errors=True,
    )

    provider: ProviderName = Field(default="openrouter", alias="AGENTICSEC_REVIEW_PROVIDER")
    worker_json: str = Field(alias="AGENTICSEC_PROJECT_REVIEW_WORKER", repr=False)
    openrouter_api_key: SecretStr | None = Field(default=None, alias="OPENROUTER_API_KEY")
    education_gateway_api_key: SecretStr | None = Field(
        default=None, alias="EDUCATION_GATEWAY_API_KEY"
    )

    @property
    def selected_key(self) -> SecretStr:
        key = (
            self.openrouter_api_key
            if self.provider == "openrouter"
            else self.education_gateway_api_key
        )
        return require_provider_api_key(self.provider, key)
