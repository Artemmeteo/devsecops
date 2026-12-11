import unicodedata
from typing import Annotated, Literal, Self

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator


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
type SkipReason = Literal[
    "file_too_large",
    "not_kubernetes",
    "yaml_invalid",
    "yaml_uncertain",
    "yaml_limit",
    "terraform_invalid",
    "terraform_limit",
    "module_unknown",
    "module_external",
    "module_outside_target",
    "module_missing",
]


class _Model(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)


class ConfigSourceFile(_Model):
    path: RelativePath
    size: int = Field(ge=0)
    line_count: int | None = Field(default=None, ge=0)


class ConfigScanLimits(_Model):
    max_files: int = Field(default=10_000, ge=0)
    max_file_bytes: int = Field(default=2 * 1024**2, ge=0)
    max_total_bytes: int = Field(default=64 * 1024**2, ge=0)


class ConfigSkip(_Model):
    path: RelativePath
    reason: SkipReason


class ConfigScanPlan(_Model):
    root: RelativePath | None
    targets: tuple[ConfigSourceFile, ...]
    context: tuple[ConfigSourceFile, ...]
    skips: tuple[ConfigSkip, ...]

    @model_validator(mode="after")
    def validate_selection(self) -> Self:
        paths = {file.path for file in (*self.targets, *self.context)}
        if len(paths) != len(self.targets) + len(self.context):
            raise ValueError("duplicate_path")
        if self.root is not None and any(
            not path.startswith(self.root + "/") for path in paths | {s.path for s in self.skips}
        ):
            raise ValueError("path_not_in_target")
        for path in paths:
            parent = path.rpartition("/")[0]
            while parent:
                if parent in paths:
                    raise ValueError("file_directory_conflict")
                parent = parent.rpartition("/")[0]
        return self

    @property
    def materialization_paths(self) -> tuple[str, ...]:
        return tuple(sorted(file.path for file in (*self.targets, *self.context)))


RuleId = Annotated[str, Field(pattern=r"^[A-Z]{2,6}-[0-9]{4}$")]
RuleTitle = Annotated[str, Field(min_length=1, max_length=160)]
RuleDescription = Annotated[str, Field(min_length=1, max_length=1200)]
RuleRemediation = Annotated[str, Field(min_length=1, max_length=400)]
type Severity = Literal["unknown", "low", "medium", "high", "critical"]
type Outcome = Literal["completed", "partial", "skipped", "failed"]
type CliFailure = Literal["cli_timeout", "cli_unavailable", "cli_output_limit"]
type TrivyFailure = CliFailure | Literal["invalid_report", "trivy_exit"]
type CoverageReason = (
    SkipReason
    | TrivyFailure
    | Literal[
        "no_targets",
        "unconfirmed_file",
        "file_diagnostic",
        "unmapped_target",
        "invalid_lines",
        "inconsistent_summary",
        "plan_not_refined",
    ]
)


class ConfigFinding(_Model):
    rule_id: RuleId
    severity: Severity
    path: RelativePath
    start_line: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)
    title: RuleTitle | None = None
    description: RuleDescription | None = None
    remediation: RuleRemediation | None = None

    @model_validator(mode="after")
    def validate_range(self) -> Self:
        if self.start_line is None and self.end_line is None:
            return self
        if self.start_line is None or self.end_line is None or self.start_line > self.end_line:
            raise ValueError("invalid_line_range")
        return self


class ConfigCoverage(_Model):
    expected: int = Field(ge=0)
    checked: int = Field(ge=0)
    skipped: int = Field(ge=0)
    failed: int = Field(ge=0)
    reason_codes: tuple[CoverageReason, ...] = ()
    limitations: tuple[Literal["inline_suppressions_unobservable"], ...] = ()

    @model_validator(mode="after")
    def validate_total(self) -> Self:
        if self.expected != self.checked + self.skipped + self.failed:
            raise ValueError("invalid_coverage")
        return self


class ConfigScanResult(_Model):
    outcome: Outcome
    coverage: ConfigCoverage
    findings: tuple[ConfigFinding, ...] = ()

    @model_validator(mode="after")
    def validate_outcome(self) -> Self:
        coverage = self.coverage
        complete = 0 < coverage.checked == coverage.expected and not coverage.limitations
        if self.outcome == "completed" and not complete:
            raise ValueError("incomplete_coverage")
        if self.outcome == "partial" and (complete or not (coverage.checked or self.findings)):
            raise ValueError("missing_coverage_gap")
        if self.outcome in {"skipped", "failed"} and (self.findings or coverage.checked):
            raise ValueError("unexpected_results")
        if self.outcome == "skipped" and coverage.expected:
            raise ValueError("unexpected_targets")
        return self
