from enum import StrEnum
from math import isclose
from typing import Annotated, Literal, Self

from pydantic import Field, SecretStr, model_validator

from secret_scanner.domain.base import Identifier, Probability, RelativePath, ValueModel

MAX_FILES = 100
MAX_FILE_BYTES = 262_144
MAX_TOTAL_BYTES = 2_097_152


class SecretType(StrEnum):
    non_secret = "non_secret"  # noqa: S105 - taxonomy label
    credential = "credential"
    password = "password"  # noqa: S105 - taxonomy label
    api_token = "api_token"  # noqa: S105 - taxonomy label
    private_key = "private_key"
    other_secret = "other_secret"  # noqa: S105 - taxonomy label


class ReasonCode(StrEnum):
    rule_match = "rule_match"
    model_threshold = "model_threshold"
    uncertain = "uncertain"
    placeholder = "placeholder"
    external_reference = "external_reference"
    public_identifier = "public_identifier"
    hash_or_checksum = "hash_or_checksum"


class Position(ValueModel):
    line: int = Field(ge=1)
    column: int = Field(ge=1)


class Span(ValueModel):
    start: Position
    end: Position

    @model_validator(mode="after")
    def ordered(self) -> Self:
        if (self.end.line, self.end.column) <= (self.start.line, self.start.column):
            raise ValueError("invalid_span")
        return self


class SourceFile(ValueModel):
    path: RelativePath = Field(repr=False)
    content: SecretStr = Field(repr=False, exclude=True)

    @model_validator(mode="after")
    def bounded(self) -> Self:
        try:
            size = len(self.content.get_secret_value().encode("utf-8"))
        except UnicodeEncodeError:
            raise ValueError("invalid_unicode") from None
        if size > MAX_FILE_BYTES:
            raise ValueError("file_too_large")
        return self


class ScanRequest(ValueModel):
    request_id: Identifier
    revision: str | None = Field(default=None, max_length=128, repr=False)
    files: tuple[SourceFile, ...] = Field(min_length=1, max_length=MAX_FILES, repr=False)

    @model_validator(mode="after")
    def bounded(self) -> Self:
        if len({file.path for file in self.files}) != len(self.files):
            raise ValueError("duplicate_path")
        if (
            sum(len(file.content.get_secret_value().encode("utf-8")) for file in self.files)
            > MAX_TOTAL_BYTES
        ):
            raise ValueError("request_too_large")
        return self


class Candidate(ValueModel):
    candidate_id: Identifier
    path: RelativePath = Field(repr=False)
    span: Span
    raw_value: SecretStr = Field(repr=False, exclude=True)
    context: SecretStr = Field(repr=False, exclude=True)
    extractor_version: Identifier
    variable_name: SecretStr = Field(
        default_factory=lambda: SecretStr(""), repr=False, exclude=True
    )
    language: Identifier = "text"
    file_type: Identifier = "text"
    rules: tuple[Identifier, ...] = ()
    extraction_quality: Literal["syntax", "text_fallback", "structured"] = "text_fallback"
    context_value_start: int | None = Field(default=None, ge=0, exclude=True, repr=False)

    @model_validator(mode="after")
    def nonempty(self) -> Self:
        if not self.raw_value.get_secret_value():
            raise ValueError("empty_candidate")
        return self


class ClassProbability(ValueModel):
    secret_type: SecretType
    probability: Probability


class CandidatePrediction(ValueModel):
    candidate_id: Identifier
    decision: Literal["secret", "non_secret", "needs_review"]
    probabilities: tuple[ClassProbability, ...] = Field(min_length=2, max_length=5)
    reason_codes: tuple[ReasonCode, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def distribution(self) -> Self:
        labels = [p.secret_type for p in self.probabilities]
        if len(set(labels)) != len(labels) or SecretType.non_secret not in labels:
            raise ValueError("invalid_class_mapping")
        if not isclose(sum(p.probability for p in self.probabilities), 1, abs_tol=1e-6):
            raise ValueError("invalid_probability_sum")
        return self

    @property
    def p_secret(self) -> float:
        return sum(
            p.probability for p in self.probabilities if p.secret_type != SecretType.non_secret
        )


class ModelIdentity(ValueModel):
    name: Identifier
    version: str = Field(pattern=r"^[1-9][0-9]*$")
    run_id: str = Field(pattern=r"^[a-f0-9]{32}$")
    bundle_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")] | None = None


class BackendIdentity(ValueModel):
    name: Literal["custom", "credsweeper", "betterleaks"]
    version: Identifier
    model: ModelIdentity | None = None
    rules_version: Identifier | None = None
    bundle_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")] | None = None
    training_run_id: Annotated[str, Field(pattern=r"^[a-f0-9]{32}$")] | None = None

    @model_validator(mode="after")
    def actual_identity(self) -> Self:
        if self.name != "custom" and any(
            v is not None for v in (self.model, self.bundle_sha256, self.training_run_id)
        ):
            raise ValueError("external_backend_has_model_metadata")
        if self.model is None and self.rules_version is None:
            raise ValueError("missing_model_or_rules_identity")
        return self


class NativeEvidence(ValueModel):
    backend: Literal["credsweeper", "betterleaks"]
    rule_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_. /:+()-]+$")
    category: str | None = Field(default=None, max_length=128, pattern=r"^[A-Za-z0-9_. /:+()-]+$")
    severity: Literal["low", "medium", "high", "critical", "info", "unknown"] | None = None
    confidence: float | None = Field(default=None, ge=0, le=1, allow_inf_nan=False)
    confidence_level: Literal["weak", "moderate", "strong", "low", "medium", "high"] | None = None
    ml_probability: float | None = Field(default=None, ge=0, le=1, allow_inf_nan=False)
    entropy: float | None = Field(default=None, ge=0, le=64, allow_inf_nan=False)


class Finding(ValueModel):
    path: RelativePath = Field(repr=False)
    span: Span
    secret_type: SecretType | None
    decision_source: Literal["model", "rule", "hybrid", "external_scanner"]
    decision: Literal["secret", "needs_review"] = "secret"
    score: Probability | None = None
    reason_codes: tuple[ReasonCode, ...] = Field(min_length=1)
    redacted_value: Literal["[REDACTED]"] = "[REDACTED]"
    fingerprint: str = Field(pattern=r"^hmac-sha256:[A-Za-z0-9_.-]+:[a-f0-9]{64}$")
    validity_status: Literal["not_checked"] = "not_checked"
    rule_id: Identifier | None = None
    rule_version: Identifier | None = None
    native: NativeEvidence | None = None

    @model_validator(mode="after")
    def positive_type(self) -> Self:
        if self.decision_source == "external_scanner":
            if self.secret_type is not None or self.score is not None or self.native is None:
                raise ValueError("native_finding_semantics")
        elif self.secret_type is None or self.native is not None:
            raise ValueError("custom_finding_semantics")
        if self.secret_type == SecretType.non_secret:
            raise ValueError("finding_cannot_be_non_secret")
        return self


class FileCoverage(ValueModel):
    extraction_mode: Literal["syntax_and_text", "text_fallback"] | None = None
    path: RelativePath = Field(repr=False)
    status: Literal["scanned", "skipped", "failed"]
    reason: (
        Literal["unsupported_type", "binary_content", "resource_limit", "backend_error", "timeout"]
        | None
    ) = None

    @model_validator(mode="after")
    def reason_required(self) -> Self:
        if (self.status == "scanned") != (self.reason is None):
            raise ValueError("invalid_coverage_reason")
        return self


class ScanCoverage(ValueModel):
    files: tuple[FileCoverage, ...] = Field(min_length=1, max_length=MAX_FILES)

    @model_validator(mode="after")
    def unique(self) -> Self:
        if len({file.path for file in self.files}) != len(self.files):
            raise ValueError("duplicate_coverage_path")
        return self


class ScanResult(ValueModel):
    request_id: Identifier
    status: Literal["completed", "partial", "failed"]
    findings: tuple[Finding, ...] = ()
    coverage: ScanCoverage
    warnings: tuple[Literal["incomplete_scan", "backend_unavailable", "resource_limit"], ...] = ()
    duration_ms: float = Field(ge=0)
    backend: BackendIdentity

    @model_validator(mode="after")
    def consistent(self) -> Self:
        scanned = {f.path for f in self.coverage.files if f.status == "scanned"}
        expected = (
            "completed"
            if len(scanned) == len(self.coverage.files)
            else "partial"
            if scanned
            else "failed"
        )
        if self.status != expected:
            raise ValueError("inconsistent_scan_status")
        if any(f.path not in scanned for f in self.findings):
            raise ValueError("finding_outside_scanned_coverage")
        if self.status != "completed" and "incomplete_scan" not in self.warnings:
            raise ValueError("incomplete_scan_warning_required")
        return self
