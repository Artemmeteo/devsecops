import re
import unicodedata
from ipaddress import IPv6Address
from typing import Annotated, Literal, Self, cast
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    ValidatorFunctionWrapHandler,
    field_validator,
    model_validator,
)
from pydantic_core import PydanticCustomError


class ReviewModel(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)


type SbomMediaType = Literal["application/spdx+json", "application/vnd.cyclonedx+json"]
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
_PlatformIdentifier = Annotated[str, Field(max_length=32, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")]


def relative_path(path: str) -> str:
    if (
        len(path) > 1024
        or ":" in path
        or "\\" in path
        or any(part in {"", ".", ".."} for part in path.split("/"))
        or any(unicodedata.category(char).startswith("C") for char in path)
    ):
        raise ValueError("invalid_relative_path")
    return path


RelativePath = Annotated[str, AfterValidator(relative_path)]
Identifier = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")]
ErrorCode = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
Version = Annotated[int, Field(gt=0)]
Text = Annotated[str, Field(min_length=1)]
type Outcome = Literal["completed", "partial", "skipped", "failed"]
type Role = Literal["evidence_verifier", "recommendation_writer"]
type DataMode = Literal["metadata_only", "approved_excerpts"]


class ScanRef(ReviewModel):
    project_id: Text
    run_id: UUID
    snapshot_id: Digest
    profile_id: Identifier
    profile_version: Version


class FindingRef(ReviewModel):
    execution_id: UUID
    result_id: UUID
    finding_id: UUID


_HOST_LABEL = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?"
_HOST = rf"(?:{_HOST_LABEL}(?:\.{_HOST_LABEL})*|\[[a-fA-F0-9:]+\])(?::[0-9]+)?"
_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_OCI_REF = re.compile(
    rf"(?:(?P<host>{_HOST})/)?{_COMPONENT}(?:/{_COMPONENT})*@sha256:[0-9a-f]{{64}}"
)


def _image_reference(value: str) -> str:
    match = _OCI_REF.fullmatch(value)
    if not match:
        raise ValueError("invalid_image_reference")
    host = match["host"] or ""
    if host.startswith("["):
        try:
            IPv6Address(host[1 : host.index("]")])
        except ValueError:
            raise ValueError("invalid_image_reference") from None
    return value


class OciImageRef(ReviewModel):
    reference: Annotated[
        str, Field(max_length=255 + len("@sha256:") + 64), AfterValidator(_image_reference)
    ]


class OciPlatform(ReviewModel):
    os: _PlatformIdentifier
    architecture: _PlatformIdentifier
    variant: _PlatformIdentifier | None = None


class SourceTreeTarget(ReviewModel):
    kind: Literal["source_tree"] = "source_tree"
    root: RelativePath | None = None


class SbomTarget(ReviewModel):
    kind: Literal["sbom"] = "sbom"
    blob_sha256: Digest
    media_type: SbomMediaType


class OciImageTarget(ReviewModel):
    kind: Literal["oci_image"] = "oci_image"
    image: OciImageRef
    platform: OciPlatform


AnalyzerTarget = Annotated[
    SourceTreeTarget | SbomTarget | OciImageTarget, Field(discriminator="kind")
]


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


class FileLocation(ReviewModel):
    kind: Literal["file"] = "file"
    path: RelativePath
    start_line: _LineNumber | None = None
    end_line: _LineNumber | None = None

    @model_validator(mode="after")
    def check_line_order(self) -> Self:
        if self.start_line is not None and self.end_line is not None:
            if self.end_line < self.start_line:
                raise ValueError("invalid_line_range")
        return self


class PackageLocation(ReviewModel):
    kind: Literal["package"] = "package"
    name: str = Field(min_length=1)
    version: str = Field(min_length=1)
    purl: Annotated[str, Field(pattern=r"^pkg:[a-zA-Z][a-zA-Z0-9.+-]*/\S+$")] | None = None


class ImageLocation(ReviewModel):
    kind: Literal["image"] = "image"
    layer_digest: Digest | None = None


class VulnerabilityDetails(ReviewModel):
    ecosystem: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")] | None = None
    namespace: _Namespace | None = None
    fixed_versions: tuple[_PackageVersion, ...] = ()
    lockfile_path: RelativePath | None = None
    layer_digest: _LayerDigest | None = None


class ScannedImage(ReviewModel):
    upstream_manifest_digest: _ManifestDigest
    local_manifest_digest: _ManifestDigest
    platform: OciPlatform


class FindingContext(ReviewModel):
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
        if any(char != "\n" and unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in text):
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


class ReviewFinding(ReviewModel):
    ref: FindingRef
    rule_id: str = Field(min_length=1, pattern=r"^\S+$")
    severity: Literal["unknown", "info", "low", "medium", "high", "critical"]
    location: Annotated[FileLocation | PackageLocation | ImageLocation, Field(discriminator="kind")]
    vulnerability: VulnerabilityDetails | None = None
    status: Literal["rule_match_not_validated"] | None = Field(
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


class Coverage(ReviewModel):
    """Coverage and scanner limitations reported by Project Scan."""

    unit: Literal["file", "component", "image"]
    expected: _Count | None
    checked: _Count
    skipped: _Count
    failed: _Count
    reason_codes: tuple[ErrorCode, ...] = ()
    limitations: tuple[ErrorCode, ...] = ()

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


class CoverageReason(ReviewModel):
    count: Annotated[int, Field(gt=0, strict=True)]
    sample_paths: tuple[RelativePath, ...] = Field(default=(), max_length=MAX_COVERAGE_SAMPLE_PATHS)

    @model_validator(mode="after")
    def check_sample(self) -> Self:
        if (
            len(set(self.sample_paths)) != len(self.sample_paths)
            or len(self.sample_paths) > self.count
        ):
            raise ValueError("invalid_coverage_sample")
        return self


class LanguageFileCoverage(ReviewModel):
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


class FileCoverageDetail(ReviewModel):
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


class ComponentVersion(ReviewModel):
    kind: Literal["tool", "rules", "database", "model"]
    name: str = Field(min_length=1)
    version: str | None = Field(default=None, min_length=1)
    sha256: Digest | None = None


class ReviewExecution(ReviewModel):
    execution_id: UUID
    result_id: UUID
    attempt_id: UUID
    analyzer_key: Identifier
    target_id: Digest
    target: AnalyzerTarget
    outcome: Outcome
    reason_code: ErrorCode | None = None
    coverage: Coverage
    coverage_detail: FileCoverageDetail | None = None
    findings: tuple[ReviewFinding, ...] = ()
    provenance: tuple[ComponentVersion, ...] = ()
    scanned_image: ScannedImage | None = None

    @model_validator(mode="after")
    def check_result(self) -> Self:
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


class PlanOmission(ReviewModel):
    step_key: Identifier
    target_kind: Literal["source_tree", "sbom", "oci_image"]
    requirement: Literal["required", "optional"]
    reason_code: Literal[
        "source_missing", "sbom_missing", "image_missing", "image_platform_missing"
    ]


class ReviewReport(ReviewModel):
    scan: ScanRef
    outcome: Outcome
    executions: tuple[ReviewExecution, ...]
    omissions: tuple[PlanOmission, ...] = ()


class ReviewInput(ReviewModel):
    review_id: UUID
    report: ReviewReport
    workflow_version: Version
    data_mode: DataMode = "metadata_only"


class ReviewInputV2(ReviewModel):
    review_id: UUID
    report: ReviewReport
    workflow_version: Literal[2] = 2

    @field_validator("workflow_version", mode="before")
    @classmethod
    def check_version_type(cls, value: object) -> int:
        if type(value) is not int:
            raise ValueError("invalid_review_version")
        return value


class ReviewExecutionCoverage(ReviewModel):
    execution_id: UUID
    result_id: UUID
    analyzer_key: Identifier
    target_id: Digest
    outcome: Outcome
    reason_code: ErrorCode | None
    coverage: Coverage


class ReviewCoverageSummary(ReviewModel):
    outcome: Outcome
    omissions: tuple[PlanOmission, ...]
    executions: tuple[ReviewExecutionCoverage, ...]

    @classmethod
    def from_report(cls, report: ReviewReport) -> Self:
        return cls(
            outcome=report.outcome,
            omissions=report.omissions,
            executions=tuple(
                ReviewExecutionCoverage.model_validate(execution, from_attributes=True)
                for execution in report.executions
            ),
        )


class ExcerptRef(ReviewModel):
    finding_ref: FindingRef
    path: RelativePath
    start_line: _LineNumber
    end_line: _LineNumber

    @model_validator(mode="after")
    def check_line_order(self) -> Self:
        if self.end_line < self.start_line:
            raise ValueError("invalid_line_range")
        return self


class SourceExcerpt(ReviewModel):
    ref: ExcerptRef
    text: str = Field(repr=False)


class ReviewGroup(ReviewModel):
    group_id: Identifier
    findings: tuple[ReviewFinding, ...] = Field(min_length=1)
    source_refs: tuple[FindingRef, ...] = Field(min_length=1)


class EvidenceVerdict(ReviewModel):
    model_config = ConfigDict(revalidate_instances="always")

    group_id: Identifier
    verdict: Literal["supported", "unsupported", "insufficient_evidence"]
    rationale: Text
    finding_refs: tuple[FindingRef, ...] = Field(min_length=1)
    excerpt_refs: tuple[ExcerptRef, ...] = ()


class Recommendation(ReviewModel):
    model_config = ConfigDict(revalidate_instances="always")

    group_id: Identifier
    action: Text
    priority: Literal["urgent", "high", "medium", "low"]
    rationale: Text
    finding_refs: tuple[FindingRef, ...] = Field(min_length=1)
    excerpt_refs: tuple[ExcerptRef, ...] = ()


ModelId = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*(?:[/:][a-zA-Z0-9_.-]+)*$")]


class RoleProvenance(ReviewModel):
    model_config = ConfigDict(revalidate_instances="always")

    role: Role
    prompt_version: Version
    provider: Literal["openrouter", "education_gateway"]
    requested_model_id: ModelId
    reported_model_id: ModelId | None = None

    @property
    def configuration(self) -> tuple[str, str, int]:
        return self.provider, self.requested_model_id, self.prompt_version


def _check_role_provenance(entries: tuple[RoleProvenance, ...]) -> None:
    if len(set(entries)) != len(entries):
        raise ValueError("duplicate_role_provenance")
    configurations: dict[Role, tuple[str, str, int]] = {}
    for entry in entries:
        if configurations.setdefault(entry.role, entry.configuration) != entry.configuration:
            raise ValueError("inconsistent_role_provenance")


class ReviewResult(ReviewModel):
    schema_version: Literal[1] = 1
    review_id: UUID
    scan: ScanRef
    workflow_version: Version
    coverage_summary: ReviewCoverageSummary
    verdicts: tuple[EvidenceVerdict, ...]
    recommendations: tuple[Recommendation, ...]
    processed_groups: tuple[Identifier, ...]
    over_budget_groups: tuple[Identifier, ...]
    role_provenance: tuple[RoleProvenance, ...]

    @field_validator("schema_version", mode="before")
    @classmethod
    def check_version_type(cls, value: object) -> int:
        if type(value) is not int:
            raise ValueError("invalid_schema_version")
        return value

    @model_validator(mode="after")
    def check_role_provenance(self) -> Self:
        _check_role_provenance(self.role_provenance)
        return self


type SourceContextUnavailableReason = Literal[
    "source_coordinates_missing",
    "source_file_unavailable",
    "source_file_too_large",
    "source_not_text",
    "source_range_out_of_bounds",
    "source_context_empty",
    "source_context_too_large",
]
type ReviewNotProcessedReason = Literal[
    "review_role_input_too_large",
    "review_request_budget_exhausted",
    "review_token_budget_exhausted",
    "review_deadline_exhausted",
]


class AssessedFinding(ReviewModel):
    model_config = ConfigDict(revalidate_instances="always")

    status: Literal["assessed"] = "assessed"
    finding_ref: FindingRef
    verdict: Literal["supported", "unsupported", "insufficient_evidence"]
    rationale: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1500)
    ]
    evidence_kind: Literal["source_excerpt", "package_metadata", "image_metadata"]
    excerpt_ref: ExcerptRef | None = Field(default=None, exclude_if=lambda value: value is None)

    @model_validator(mode="after")
    def check_excerpt(self) -> Self:
        if self.evidence_kind == "source_excerpt":
            if self.excerpt_ref is None or self.excerpt_ref.finding_ref != self.finding_ref:
                raise ValueError("invalid_assessment_excerpt")
        elif self.excerpt_ref is not None:
            raise ValueError("unexpected_assessment_excerpt")
        return self


class InsufficientContextFinding(ReviewModel):
    status: Literal["insufficient_context"] = "insufficient_context"
    finding_ref: FindingRef
    reason: SourceContextUnavailableReason


class UnprocessedFinding(ReviewModel):
    status: Literal["not_processed"] = "not_processed"
    finding_ref: FindingRef
    reason: ReviewNotProcessedReason


ReviewFindingAssessment = Annotated[
    AssessedFinding | InsufficientContextFinding | UnprocessedFinding, Field(discriminator="status")
]


class ReviewBatchResult(ReviewModel):
    """Assessments in input order, one per representative from ReviewGroup.findings."""

    group_id: Identifier
    batch_index: int = Field(ge=1)
    assessments: tuple[ReviewFindingAssessment, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def check_finding_refs(self) -> Self:
        if len({item.finding_ref for item in self.assessments}) != len(self.assessments):
            raise ValueError("duplicate_finding_ref")
        return self


class UnprocessedRecommendation(ReviewModel):
    finding_ref: FindingRef
    reason: ReviewNotProcessedReason


class ReviewResultV2(ReviewModel):
    schema_version: Literal[2]
    workflow_version: Literal[2]
    review_id: UUID
    scan: ScanRef
    coverage_summary: ReviewCoverageSummary
    batches: tuple[ReviewBatchResult, ...]
    recommendations: tuple[Recommendation, ...]
    recommendation_gaps: tuple[UnprocessedRecommendation, ...]
    over_budget_groups: tuple[Identifier, ...]
    role_provenance: tuple[RoleProvenance, ...]
    outcome: Literal["completed", "partial"]

    @field_validator("schema_version", "workflow_version", mode="before")
    @classmethod
    def check_version_type(cls, value: object) -> int:
        if type(value) is not int:
            raise ValueError("invalid_review_version")
        return value

    @model_validator(mode="after")
    def check_result(self) -> Self:
        _check_role_provenance(self.role_provenance)
        deferred = set(self.over_budget_groups)
        if len(deferred) != len(self.over_budget_groups):
            raise ValueError("duplicate_over_budget_group")

        batches: set[tuple[str, int]] = set()
        seen: set[FindingRef] = set()
        supported: dict[FindingRef, tuple[str, ExcerptRef | None]] = {}
        requires_partial = bool(deferred or self.recommendation_gaps)
        for batch in self.batches:
            key = (batch.group_id, batch.batch_index)
            if key in batches:
                raise ValueError("duplicate_review_batch")
            batches.add(key)
            if batch.group_id in deferred:
                raise ValueError("over_budget_group_with_batches")
            for item in batch.assessments:
                if item.finding_ref in seen:
                    raise ValueError("duplicate_finding_ref")
                seen.add(item.finding_ref)
                if not isinstance(item, AssessedFinding):
                    requires_partial = True
                elif item.verdict == "supported":
                    supported[item.finding_ref] = (batch.group_id, item.excerpt_ref)

        self._check_recommendations(supported)
        if requires_partial and self.outcome != "partial":
            raise ValueError("partial_review_required")
        return self

    def _check_recommendations(
        self, supported: dict[FindingRef, tuple[str, ExcerptRef | None]]
    ) -> None:
        uncovered = set(supported)
        for action in self.recommendations:
            refs = set(action.finding_refs)
            excerpts = set(action.excerpt_refs)
            if len(refs) != len(action.finding_refs) or len(excerpts) != len(action.excerpt_refs):
                raise ValueError("duplicate_recommendation_ref")
            allowed: set[ExcerptRef] = set()
            for ref in refs:
                evidence = supported.get(ref)
                if evidence is None or evidence[0] != action.group_id:
                    raise ValueError("invalid_recommendation_finding")
                _, excerpt = evidence
                if excerpt is not None:
                    allowed.add(excerpt)
            if not excerpts.issubset(allowed):
                raise ValueError("invalid_recommendation_excerpt")
            uncovered.difference_update(refs)

        for gap in self.recommendation_gaps:
            if gap.finding_ref not in uncovered:
                raise ValueError("invalid_recommendation_gap")
            uncovered.remove(gap.finding_ref)


ReviewResultPayload = ReviewResult | ReviewResultV2
