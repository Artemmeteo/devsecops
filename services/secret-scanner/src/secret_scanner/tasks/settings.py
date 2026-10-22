from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class TaskSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SECRET_SCANNER_TASKS_", frozen=True, env_file=None
    )

    rabbit_url: SecretStr = Field(repr=False)
    database_url: SecretStr = Field(repr=False)
    queue: str = Field(default="scan.tasks", pattern=r"^[a-z0-9._-]{1,64}$")
    bounded_queue: bool = True
    queue_max_length: int = Field(default=100, ge=1, le=1_000_000)
    delivery_limit: int = Field(default=3, ge=1, le=20)
    concurrency: int = Field(default=2, ge=1, le=32)
    inference_delay: float = Field(default=0, ge=0, le=60)
    graceful_timeout: float = Field(default=60, gt=0, le=600)
