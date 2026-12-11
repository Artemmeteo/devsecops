from typing import Annotated, Literal, Self, cast
from unicodedata import category
from uuid import UUID

from pydantic import (
    AfterValidator,
    Field,
    ValidationError,
    ValidatorFunctionWrapHandler,
    field_validator,
    model_validator,
)
from pydantic_core import PydanticCustomError

from agenticsec.project_inputs.models import Digest, OciPlatform, relative_path

from .jobs import AnalyzerJob
from .models import AnalyzerKey, ErrorCode, RunModel
from .targets import AnalyzerTarget, OciImageTarget, target_id

MAX_COVERAGE_SAMPLE_PATHS = 5

_LineNumber = Annotated[int, Field(ge=1, strict=True)]
_Count = Annotated[int, Field(ge=0, strict=True)]
_Namespace = Annotated[str, Field(max_length=512, pattern=r"^@?[a-zA-Z0-9_.+:/-]+$")]
_PackageVersion = Annotated[str, Field(max_length=256, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9.!+_~:-]*$")]
_LayerDigest = Annotated[
    str, Field(pattern=r"^(?:sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128}|blake3:[0-9a-f]{64})$")
]
_ManifestDigest = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
_INLINE_SUPPRESSIONS_UNOBSERVABLE = "inline_suppressions_unobservable"


class FileLocation(RunModel):
    kind: Literal["file"] = "file"
    path: Annotated[str, AfterValidator(relative_path)]
    start_line: _LineNumber | None = None
    end_line: _LineNumber | None = None

    @model_validator(mode="after")
    def check_line_order(self) -> Self:
        if self.start_line is not None and self.end_line is not None:
            if self.end_line < self.start_line:
                raise ValueError("invalid_line_range")
        return self


class PackageLocation(RunModel):
    kind: Literal["package"] = "package"
    name: str = Field(min_length=1)
    version: str = Field(min_length=1)
    purl: Annotated[str, Field(pattern=r"^pkg:[a-zA-Z][a-zA-Z0-9.+-]*/\S+$")] | None = None


class ImageLocation(RunModel):
    kind: Literal["image"] = "image"
    layer_digest: Digest | None = None


class VulnerabilityDetails(RunModel):
    ecosystem: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")] | None = None
    namespace: _Namespace | None = None
    fixed_versions: tuple[_PackageVersion, ...] = ()
    lockfile_path: Annotated[str, AfterValidator(relative_path)] | None = None
    layer_digest: _LayerDigest | None = None


class ScannedImage(RunModel):
    upstream_manifest_digest: _ManifestDigest
    local_manifest_digest: _ManifestDigest
    platform: OciPlatform


class FindingContext(RunModel):
    origin: Literal["scanner_rule", "rule_bundle", "scanner_advisory"]
    title: str | None = Field(
        default=None, min_length=1, max_length=160, exclude_if=lambda value: value is None
    )
    description: str | None = Field(
        default=None, min_length=1, max_length=1200, exclude_if=lambda value: value is None
    )
    remediation: str | None = Field(
        default=None, min_length=1, max_length=400, exclude_if=lambda value: value is None
    )

    @field_validator("title", "description", "remediation", mode="wrap")
    @classmethod
    def normalize_text(cls, value: object, handler: ValidatorFunctionWrapHandler) -> str | None:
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

    @model_validator(mode="after")
    def require_text(self) -> Self:
        if self.title is None and self.description is None and self.remediation is None:
            raise PydanticCustomError("empty_finding_context", "Finding context requires text")
        return self


class Finding(RunModel):
    finding_id: UUID
    rule_id: str = Field(min_length=1, pattern=r"^\S+$")
    severity: Literal["unknown", "info", "low", "medium", "high", "critical"]
    location: Annotated[FileLocation | PackageLocation | ImageLocation, Field(discriminator="kind")]
    vulnerability: VulnerabilityDetails | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    context: FindingContext | None = Field(default=None, exclude_if=lambda value: value is None)

    @field_validator("context", mode="wrap")
    @classmethod
    def omit_empty_context(
        cls, value: object, handler: ValidatorFunctionWrapHandler
    ) -> FindingContext | None:
        try:
            return cast(FindingContext | None, handler(value))
        except ValidationError as exc:
            errors = exc.errors(include_input=False)
            if len(errors) == 1 and errors[0]["type"] == "empty_finding_context":
                return None
            raise


class Coverage(RunModel):
    """Validate reported counts. Adapters verify the evidence behind them.

    Semgrep counts a file listed in paths.scanned when no skip or error was recorded
    for it. That is sufficient evidence of a check. Supply Chain adapters require
    evidence specific to each lockfile (unit=file), the SBOM component inventory,
    or analysis of the image's system packages and libraries, depending on the target.
    Findings are independent of coverage, including when the findings list is empty.
    """

    unit: Literal["file", "component", "image"]
    expected: _Count | None
    checked: _Count
    skipped: _Count
    failed: _Count
    reason_codes: tuple[ErrorCode, ...] = ()
    limitations: tuple[ErrorCode, ...] = Field(default=(), exclude_if=lambda codes: not codes)

    @model_validator(mode="after")
    def check_total(self) -> Self:
        if self.expected is not None and self.checked + self.skipped + self.failed > self.expected:
            raise ValueError("coverage_exceeds_expected")
        return self

    @property
    def has_full_counts(self) -> bool:
        return self.expected == self.checked and self.skipped == 0 and self.failed == 0

    @property
    def is_complete(self) -> bool:
        return self.has_full_counts and _INLINE_SUPPRESSIONS_UNOBSERVABLE not in self.limitations


class CoverageReason(RunModel):
    count: Annotated[int, Field(gt=0, strict=True)]
    sample_paths: tuple[Annotated[str, AfterValidator(relative_path)], ...] = Field(
        default=(), max_length=MAX_COVERAGE_SAMPLE_PATHS
    )

    @model_validator(mode="after")
    def check_sample(self) -> Self:
        if (
            len(set(self.sample_paths)) != len(self.sample_paths)
            or len(self.sample_paths) > self.count
        ):
            raise ValueError("invalid_coverage_sample")
        return self


class LanguageFileCoverage(RunModel):
    expected: _Count
    checked: _Count
    skipped: _Count
    failed: _Count
    reasons: dict[ErrorCode, CoverageReason]

    @model_validator(mode="after")
    def check_counts(self) -> Self:
        affected = self.skipped + self.failed
        if self.checked + affected != self.expected:
            raise ValueError("language_coverage_total_mismatch")
        counts = [reason.count for reason in self.reasons.values()]
        # A file can have more than one diagnostic, but only one final status.
        if any(count > affected for count in counts) or sum(counts) < affected:
            raise ValueError("language_reason_count_mismatch")
        return self


class FileCoverageDetail(RunModel):
    languages: dict[ErrorCode, LanguageFileCoverage]
    policy_exclusions: dict[ErrorCode, CoverageReason]

    def matches(self, coverage: Coverage) -> bool:
        rows = self.languages.values()
        return (
            coverage.unit == "file"
            and coverage.expected == sum(row.expected for row in rows)
            and coverage.checked == sum(row.checked for row in rows)
            and coverage.skipped == sum(row.skipped for row in rows)
            and coverage.failed == sum(row.failed for row in rows)
            and set(coverage.reason_codes) == {code for row in rows for code in row.reasons}
        )


class ComponentVersion(RunModel):
    kind: Literal["tool", "rules", "database", "model"]
    name: str = Field(min_length=1)
    version: str | None = Field(default=None, min_length=1)
    sha256: Digest | None = None


class ReportArtifactRef(RunModel):
    artifact_id: UUID
    artifact_type: str = Field(min_length=1)
    media_type: str = Field(min_length=1)
    sha256: Digest


class AnalyzerResult(RunModel):
    schema_version: Literal[1] = 1
    result_id: UUID
    run_id: UUID
    execution_id: UUID
    attempt_id: UUID
    snapshot_id: Digest
    analyzer_key: AnalyzerKey
    target_id: Digest
    target: AnalyzerTarget
    outcome: Literal["completed", "skipped", "partial", "failed"]
    reason_code: ErrorCode | None = None
    findings: tuple[Finding, ...] = ()
    coverage: Coverage
    coverage_detail: FileCoverageDetail | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    provenance: tuple[ComponentVersion, ...] = ()
    artifacts: tuple[ReportArtifactRef, ...] = ()
    scanned_image: ScannedImage | None = Field(default=None, exclude_if=lambda value: value is None)

    @field_validator("schema_version", mode="before")
    @classmethod
    def check_schema_version_type(cls, value: object) -> int:
        if type(value) is not int:
            raise ValueError("invalid_schema_version")
        return value

    @model_validator(mode="after")
    def check_result(self) -> Self:
        if self.target_id != target_id(self.target):
            raise ValueError("target_id_mismatch")
        if self.coverage_detail is not None and not self.coverage_detail.matches(self.coverage):
            raise ValueError("file_coverage_detail_mismatch")
        if self.scanned_image is not None:
            if not isinstance(self.target, OciImageTarget):
                raise ValueError("scanned_image_requires_oci_target")
            requested, actual = self.target.platform, self.scanned_image.platform
            if (requested.os, requested.architecture) != (actual.os, actual.architecture) or (
                requested.variant is not None and requested.variant != actual.variant
            ):
                raise ValueError("scanned_image_platform_mismatch")
        if self.outcome != "completed" and self.reason_code is None:
            raise ValueError("missing_reason_code")
        if self.outcome == "completed" and not self.coverage.is_complete:
            raise ValueError("completed_requires_full_coverage")
        if self.outcome == "partial":
            if self.coverage.is_complete:
                raise ValueError("partial_requires_incomplete_coverage")
            if (
                self.coverage.has_full_counts
                and self.reason_code != _INLINE_SUPPRESSIONS_UNOBSERVABLE
            ):
                raise ValueError("inline_suppressions_unobservable_reason_required")
        if self.outcome == "skipped" and self.coverage.checked != 0:
            raise ValueError("skipped_with_checked_units")
        if self.outcome in {"skipped", "failed"} and self.findings:
            raise ValueError("unexpected_findings")
        return self


def failed_result(
    job: AnalyzerJob, attempt_id: UUID, result_id: UUID, reason: ErrorCode
) -> AnalyzerResult:
    units: dict[str, Literal["file", "component", "image"]] = {
        "source_tree": "file",
        "sbom": "component",
        "oci_image": "image",
    }
    return AnalyzerResult(
        result_id=result_id,
        attempt_id=attempt_id,
        execution_id=job.execution_id,
        run_id=job.run_id,
        snapshot_id=job.snapshot_id,
        analyzer_key=job.analyzer_key,
        target=job.target,
        target_id=job.target_id,
        outcome="failed",
        reason_code=reason,
        coverage=Coverage(
            unit=units[job.target.kind],
            expected=None,
            checked=0,
            skipped=0,
            failed=0,
            reason_codes=(reason,),
        ),
    )


def matches_job(
    result: AnalyzerResult, job: AnalyzerJob, attempt_id: UUID, result_id: UUID
) -> bool:
    return (
        result.execution_id == job.execution_id
        and result.run_id == job.run_id
        and result.snapshot_id == job.snapshot_id
        and result.analyzer_key == job.analyzer_key
        and result.target_id == job.target_id
        and result.target == job.target
        and result.attempt_id == attempt_id
        and result.result_id == result_id
    )
