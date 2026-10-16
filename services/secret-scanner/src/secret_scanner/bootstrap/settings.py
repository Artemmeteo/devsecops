"""Explicit configuration; ML frameworks are imported only when probing devices."""

import importlib
import platform
from typing import Literal

from pydantic import Field, SecretStr, ValidationError, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from secret_scanner.infrastructure.registry.mlflow import validate_tracking_uri


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SECRET_SCANNER_",
        extra="forbid",
        hide_input_in_errors=True,
        frozen=True,
        env_file=None,
    )
    backend: Literal["custom", "credsweeper", "betterleaks"] = "custom"
    device: Literal["auto", "cpu", "mps", "cuda"] = "auto"
    in_container: bool = False
    fingerprint_key: SecretStr | None = Field(default=None, repr=False)
    fingerprint_key_id: str = Field(default="local-v1", pattern=r"^[A-Za-z0-9_.-]+$")
    mlflow_tracking_uri: str = Field(default="http://127.0.0.1:5001", repr=False)
    max_batch_size: int = Field(default=8, ge=1, le=64)

    @field_validator("mlflow_tracking_uri")
    @classmethod
    def valid_uri(cls, value: str) -> str:
        return validate_tracking_uri(value)


def load_settings() -> Settings:
    try:
        return Settings()
    except ValidationError:
        raise ValueError("invalid_scanner_settings") from None


def resolve_device(
    requested: Literal["auto", "cpu", "mps", "cuda"], *, in_container: bool = False
) -> str:
    if requested == "cpu":
        return "cpu"
    try:
        torch = importlib.import_module("torch")
    except ImportError:
        if requested == "auto":
            return "cpu"
        raise ValueError("requested_device_unavailable") from None
    cuda = bool(torch.cuda.is_available())
    mps = (
        not in_container
        and platform.system() == "Darwin"
        and bool(torch.backends.mps.is_built())
        and bool(torch.backends.mps.is_available())
    )
    if requested == "auto":
        return "cuda" if cuda else "mps" if mps else "cpu"
    if (requested == "cuda" and cuda) or (requested == "mps" and mps):
        return requested
    raise ValueError("requested_device_unavailable")
