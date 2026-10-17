from typing import Literal

from pydantic import Field, SecretStr, ValidationError, model_validator

from secret_scanner.domain.base import Identifier, Probability, RelativePath, ValueModel
from secret_scanner.domain.models import (
    MAX_FILES,
    ScanRequest,
    ScanResult,
    SourceFile,
)

MAX_BODY_BYTES = 13_000_000


class SourceFileDTO(ValueModel):
    path: RelativePath = Field(repr=False)
    content: SecretStr = Field(repr=False)


class ProcessRequestDTO(ValueModel):
    request_id: Identifier
    revision: str | None = Field(default=None, max_length=128, repr=False)
    files: tuple[SourceFileDTO, ...] = Field(min_length=1, max_length=MAX_FILES, repr=False)

    @model_validator(mode="after")
    def validate_limits(self) -> "ProcessRequestDTO":
        self.to_domain()
        return self

    def to_domain(self) -> ScanRequest:
        return ScanRequest(
            request_id=self.request_id,
            revision=self.revision,
            files=tuple(SourceFile(path=f.path, content=f.content) for f in self.files),
        )


class PositionDTO(ValueModel):
    line: int = Field(ge=1)
    column: int = Field(ge=1)


class SpanDTO(ValueModel):
    start: PositionDTO
    end: PositionDTO


class NativeEvidenceDTO(ValueModel):
    backend: Literal["credsweeper", "betterleaks"]
    rule_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_. /:+()-]+$")
    category: str | None = Field(default=None, max_length=128, pattern=r"^[A-Za-z0-9_. /:+()-]+$")
    severity: Literal["low", "medium", "high", "critical", "info", "unknown"] | None = None
    confidence: float | None = Field(default=None, ge=0, le=1, allow_inf_nan=False)
    confidence_level: Literal["weak", "moderate", "strong", "low", "medium", "high"] | None = None
    ml_probability: float | None = Field(default=None, ge=0, le=1, allow_inf_nan=False)
    entropy: float | None = Field(default=None, ge=0, le=64, allow_inf_nan=False)


class FindingDTO(ValueModel):
    path: RelativePath = Field(repr=False)
    span: SpanDTO
    secret_type: (
        Literal["credential", "password", "api_token", "private_key", "other_secret"] | None
    )
    decision_source: Literal["model", "rule", "hybrid", "external_scanner"]
    decision: Literal["secret", "needs_review"]
    score: Probability | None
    reason_codes: tuple[
        Literal[
            "rule_match",
            "model_threshold",
            "uncertain",
            "placeholder",
            "external_reference",
            "public_identifier",
            "hash_or_checksum",
        ],
        ...,
    ] = Field(min_length=1)
    redacted_value: Literal["[REDACTED]"]
    fingerprint: str = Field(pattern=r"^hmac-sha256:[A-Za-z0-9_.-]+:[a-f0-9]{64}$")
    validity_status: Literal["not_checked"]
    rule_id: Identifier | None = None
    rule_version: Identifier | None = None
    native: NativeEvidenceDTO | None = None


class ModelIdentityDTO(ValueModel):
    name: Identifier
    version: str = Field(pattern=r"^[1-9][0-9]*$")
    run_id: str = Field(pattern=r"^[a-f0-9]{32}$")
    bundle_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")


class BackendIdentityDTO(ValueModel):
    name: Literal["custom", "credsweeper", "betterleaks"]
    version: Identifier
    model: ModelIdentityDTO | None
    rules_version: Identifier | None
    bundle_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    training_run_id: str | None = Field(default=None, pattern=r"^[a-f0-9]{32}$")


class FileCoverageDTO(ValueModel):
    extraction_mode: Literal["syntax_and_text", "text_fallback"] | None = None
    path: RelativePath = Field(repr=False)
    status: Literal["scanned", "skipped", "failed"]
    reason: (
        Literal["unsupported_type", "binary_content", "resource_limit", "backend_error", "timeout"]
        | None
    )


class CoverageDTO(ValueModel):
    files: tuple[FileCoverageDTO, ...] = Field(min_length=1, max_length=MAX_FILES)


class ProcessResponseDTO(ValueModel):
    request_id: Identifier
    status: Literal["completed", "partial", "failed"]
    findings: tuple[FindingDTO, ...]
    coverage: CoverageDTO
    warnings: tuple[Literal["incomplete_scan", "backend_unavailable", "resource_limit"], ...]
    duration_ms: float = Field(ge=0)
    backend: BackendIdentityDTO

    @model_validator(mode="after")
    def validate_semantics(self) -> "ProcessResponseDTO":
        ScanResult.model_validate(self.model_dump())
        return self

    @classmethod
    def from_domain(cls, result: ScanResult) -> "ProcessResponseDTO":
        return cls.model_validate(result.model_dump(mode="json"))


class ErrorDTO(ValueModel):
    code: Literal[
        "invalid_request",
        "request_too_large",
        "scan_unavailable",
        "internal_error",
        "scan_overloaded",
        "scan_timeout",
        "request_timeout",
    ]
    message: Literal[
        "Request rejected",
        "Scan unavailable",
        "Internal error",
        "Scan overloaded",
        "Scan timed out",
        "Request timed out",
    ]


class InvalidRequestError(ValueError):
    def __init__(self, *, too_large: bool = False) -> None:
        self.error = ErrorDTO(
            code="request_too_large" if too_large else "invalid_request",
            message="Request rejected",
        )
        super().__init__(self.error.code)


def parse_process_request(body: bytes) -> ScanRequest:
    if len(body) > MAX_BODY_BYTES:
        raise InvalidRequestError(too_large=True)
    try:
        return ProcessRequestDTO.model_validate_json(body).to_domain()
    except ValidationError:
        raise InvalidRequestError from None
