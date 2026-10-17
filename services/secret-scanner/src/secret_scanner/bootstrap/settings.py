import importlib
import platform
from typing import TYPE_CHECKING, Literal

from pydantic import Field, SecretStr, ValidationError, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

if TYPE_CHECKING:
    from secret_scanner.infrastructure.scanners.http import HttpScannerBackend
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
    scanner_service_url: str | None = None
    scanner_service_timeout: float = Field(default=100, gt=0, le=180)
    max_batch_size: int = Field(default=8, ge=1, le=64)

    model_name: str = "agenticsec-secret-detector"
    request_timeout: float = Field(default=120, gt=0, le=600)
    body_timeout: float = Field(default=10, gt=0, le=60)
    max_http_requests: int = Field(default=4, ge=1, le=16)
    max_candidates_per_file: int = Field(default=2000, ge=1, le=10000)
    max_candidates: int = Field(default=4000, ge=1, le=10000)

    @model_validator(mode="before")
    @classmethod
    def selected_fields(cls, values: dict[str, object]) -> dict[str, object]:
        values = dict(values)
        unused = (
            ("scanner_service_url", "scanner_service_timeout")
            if values.get("backend", "custom") == "custom"
            else (
                "device",
                "in_container",
                "fingerprint_key",
                "fingerprint_key_id",
                "mlflow_tracking_uri",
                "model_name",
                "max_batch_size",
                "max_candidates_per_file",
                "max_candidates",
            )
        )
        for name in unused:
            values.pop(name, None)
        return values

    @model_validator(mode="after")
    def selected_backend(self) -> "Settings":
        if self.backend == "custom":
            validate_tracking_uri(self.mlflow_tracking_uri)
            from pydantic import TypeAdapter

            from secret_scanner.domain.base import Identifier

            TypeAdapter(Identifier).validate_python(self.model_name)
        return self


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


def external_backend(settings: Settings) -> "HttpScannerBackend":
    from secret_scanner.infrastructure.scanners.http import HttpScannerBackend

    if settings.backend == "custom":
        raise ValueError("external_backend_required")
    return HttpScannerBackend(
        settings.scanner_service_url
        or (
            "http://127.0.0.1:8011"
            if settings.backend == "credsweeper"
            else "http://127.0.0.1:8012"
        ),
        settings.backend,
        "1.19.3" if settings.backend == "credsweeper" else "1.9.0",
        settings.scanner_service_timeout,
    )
