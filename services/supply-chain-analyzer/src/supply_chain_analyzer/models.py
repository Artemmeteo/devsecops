from collections.abc import Iterable
from typing import Annotated, Literal, Self
from unicodedata import category
from urllib.parse import unquote

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    ValidationError,
    ValidationInfo,
    ValidatorFunctionWrapHandler,
    WrapValidator,
    model_validator,
)


class _Model(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)

    @model_validator(mode="before")
    @classmethod
    def reject_unknown_fields(cls, data: object) -> object:
        # An unknown field name could itself contain untrusted content.
        if isinstance(data, dict) and data.keys() - cls.model_fields.keys():
            raise ValueError("unexpected_fields")
        return data


def _validate_relative_path(path: str) -> str:
    if (
        ":" in path
        or "\\" in path
        or not path.isprintable()
        or any(part in {"", ".", ".."} for part in path.split("/"))
    ):
        raise ValueError("invalid_relative_path")
    return path


def _validate_purl(purl: str) -> str:
    decoded = unquote(purl)
    if not decoded.isprintable() or "://" in decoded or "\ufffd" in decoded:
        raise ValueError("invalid_purl")
    return purl


def _read_json_array(value: object, info: ValidationInfo) -> object:
    # The model's pre-validator receives decoded data, including JSON arrays as lists.
    if info.mode == "json" and isinstance(value, list):
        return tuple(value)
    return value


type _JsonTuple[T] = Annotated[tuple[T, ...], BeforeValidator(_read_json_array)]


VulnerabilityId = Annotated[str, Field(max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")]
PackageName = Annotated[
    str,
    Field(
        max_length=512,
        pattern=r"^@?[A-Za-z0-9_][A-Za-z0-9._+-]*(?:[/:][A-Za-z0-9_][A-Za-z0-9._+-]*)*$",
    ),
]
PackageVersion = Annotated[str, Field(max_length=256, pattern=r"^[A-Za-z0-9][A-Za-z0-9.!+_~:-]*$")]
Ecosystem = Annotated[str, Field(max_length=64, pattern=r"^[a-z0-9][a-z0-9._-]*$")]
RelativePath = Annotated[str, Field(max_length=1024), AfterValidator(_validate_relative_path)]
LayerDigest = Annotated[
    str, Field(pattern=r"^(?:sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128}|blake3:[0-9a-f]{64})$")
]

_PURL_COMPONENT = r"(?:[A-Za-z0-9._~+-]|%[0-9A-Fa-f]{2})+"
_PURL_QUALIFIER = r"(?:arch|classifier|distro|epoch|os|type)=[A-Za-z0-9._~+-]+"
PackageUrl = Annotated[
    str,
    Field(
        max_length=1024,
        pattern=(
            rf"^pkg:[a-z][a-z0-9.+-]*/{_PURL_COMPONENT}(?:/{_PURL_COMPONENT})*"
            rf"(?:@{_PURL_COMPONENT})?(?:\?{_PURL_QUALIFIER}(?:&{_PURL_QUALIFIER})*)?"
            rf"(?:#{_PURL_COMPONENT}(?:/{_PURL_COMPONENT})*)?$"
        ),
    ),
    AfterValidator(_validate_purl),
]

type Severity = Literal["unknown", "negligible", "low", "medium", "high", "critical"]
type Outcome = Literal["completed", "partial", "skipped", "failed"]
type CoverageUnit = Literal["lockfile", "sbom", "image", "package", "layer"]
type FailureCategory = Literal["permanent", "temporary"]
type FailureCode = Literal[
    "invalid_input",
    "invalid_report",
    "cli_timeout",
    "cli_unavailable",
    "cli_output_limit",
    "cli_exit",
    "database_unavailable",
    "unsupported_format",
    "input_limit",
]
type CoverageReason = (
    FailureCode
    | Literal[
        "no_targets",
        "unconfirmed_unit",
        "sbom_coverage_unverified",
        "image_library_unverified",
        "image_scan_unverified",
        "image_os_unverified",
        "image_os_eol",
        "image_os_unsupported",
    ]
)
_IMAGE_COVERAGE_REASONS = {
    "image_library_unverified",
    "image_os_unverified",
    "image_os_eol",
    "image_os_unsupported",
    "image_scan_unverified",
}


def _normalize_advisory_text(value: object, handler: ValidatorFunctionWrapHandler) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.replace("\r\n", "\n")
    if any(char != "\n" and category(char) in {"Cc", "Cf", "Cs"} for char in text):
        return None
    text = text.strip()
    try:
        handler(text)
    except ValidationError:
        return None
    return text


type _AdvisoryText[T] = Annotated[T | None, WrapValidator(_normalize_advisory_text)]
AdvisoryTitle = _AdvisoryText[Annotated[str, Field(min_length=1, max_length=160)]]
AdvisoryDescription = _AdvisoryText[Annotated[str, Field(min_length=1, max_length=1200)]]


def unique_advisory_text(values: Iterable[str | None]) -> str | None:
    variants = {value for value in values if value}
    return next(iter(variants)) if len(variants) == 1 else None


class PackageVulnerability(_Model):
    vulnerability_id: VulnerabilityId
    severity: Severity
    package_name: PackageName
    installed_version: PackageVersion
    purl: PackageUrl | None = None
    ecosystem: Ecosystem | None = None
    namespace: PackageName | None = None
    fixed_versions: _JsonTuple[PackageVersion] = ()
    lockfile_path: RelativePath | None = None
    layer_digest: LayerDigest | None = None
    title: AdvisoryTitle = Field(default=None, exclude_if=lambda value: value is None)
    description: AdvisoryDescription = Field(default=None, exclude_if=lambda value: value is None)


class ScanCoverage(_Model):
    unit: CoverageUnit
    expected: int = Field(ge=0)
    checked: int = Field(ge=0)
    skipped: int = Field(ge=0)
    failed: int = Field(ge=0)
    reason_codes: _JsonTuple[CoverageReason] = ()

    @model_validator(mode="after")
    def validate_counts(self) -> Self:
        if "sbom_coverage_unverified" in self.reason_codes and self.unit != "package":
            raise ValueError("invalid_sbom_coverage_unit")
        if self.unit != "image" and _IMAGE_COVERAGE_REASONS.intersection(self.reason_codes):
            raise ValueError("invalid_image_coverage_unit")
        if self.expected != self.checked + self.skipped + self.failed:
            raise ValueError("invalid_coverage_total")
        if len(set(self.reason_codes)) != len(self.reason_codes):
            raise ValueError("duplicate_coverage_reason")
        if self.skipped + self.failed > 0 and not self.reason_codes:
            raise ValueError("missing_coverage_reason")
        if "no_targets" in self.reason_codes and (
            self.expected or self.reason_codes != ("no_targets",)
        ):
            raise ValueError("unexpected_no_targets")
        if 0 < self.checked == self.expected and self.reason_codes:
            raise ValueError("unexpected_coverage_reason")
        return self


class ScanReport(_Model):
    outcome: Outcome
    coverage: ScanCoverage
    findings: _JsonTuple[PackageVulnerability] = ()

    @model_validator(mode="after")
    def validate_outcome(self) -> Self:
        coverage = self.coverage
        complete = 0 < coverage.checked == coverage.expected
        has_results = bool(coverage.checked or self.findings)
        if self.outcome == "completed" and not complete:
            raise ValueError("incomplete_coverage")
        partial_evidence = (
            has_results
            or "sbom_coverage_unverified" in coverage.reason_codes
            or bool(_IMAGE_COVERAGE_REASONS.intersection(coverage.reason_codes))
        )
        if self.outcome == "partial" and (
            coverage.checked == coverage.expected or not partial_evidence
        ):
            raise ValueError("missing_partial_coverage")
        if self.outcome in {"skipped", "failed"} and has_results:
            raise ValueError("unexpected_results")
        if self.outcome == "skipped" and (
            coverage.failed or (coverage.expected == 0 and coverage.reason_codes != ("no_targets",))
        ):
            raise ValueError("invalid_skipped_coverage")
        if self.outcome == "failed" and (
            not coverage.reason_codes or "no_targets" in coverage.reason_codes
        ):
            raise ValueError("missing_failure_reason")
        return self


class ScannerFailure(_Model):
    """A failure with no usable report and no tool-provided diagnostics."""

    category: FailureCategory
    code: FailureCode
