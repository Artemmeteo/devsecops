import json
from collections.abc import Collection
from typing import Literal
from unicodedata import category

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    ValidatorFunctionWrapHandler,
    field_validator,
)

from config_analyzer.models import (
    ConfigCoverage,
    ConfigFinding,
    ConfigScanPlan,
    ConfigScanResult,
    ConfigSourceFile,
    CoverageReason,
    Outcome,
    RuleDescription,
    RuleId,
    RuleRemediation,
    RuleTitle,
    Severity,
    TrivyFailure,
)
from config_analyzer.scope import Scanner, scanner_for


class _DTO(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="ignore", hide_input_in_errors=True)


class _Engine(_DTO):
    version: Literal["0.77.0"] = Field(alias="Version")


class _Summary(_DTO):
    successes: int = Field(alias="Successes", ge=0)
    failures: int = Field(alias="Failures", ge=0)


class _Cause(_DTO):
    start: int | None = Field(default=None, alias="StartLine")
    end: int | None = Field(default=None, alias="EndLine")


type _Level = Literal["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
_SEVERITIES: dict[_Level, Severity] = {
    "UNKNOWN": "unknown",
    "LOW": "low",
    "MEDIUM": "medium",
    "HIGH": "high",
    "CRITICAL": "critical",
}


class _Check(_DTO):
    rule_id: RuleId = Field(alias="ID")
    severity: _Level = Field(alias="Severity")
    status: Literal["PASS", "FAIL"] = Field(alias="Status")
    cause: _Cause = Field(default_factory=_Cause, alias="CauseMetadata")
    title: RuleTitle | None = Field(default=None, alias="Title")
    description: RuleDescription | None = Field(default=None, alias="Description")
    remediation: RuleRemediation | None = Field(default=None, alias="Resolution")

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


class _Row(_DTO):
    target: str = Field(alias="Target", min_length=1, repr=False, exclude=True)
    category: Literal["config"] = Field(alias="Class")
    scanner: Scanner = Field(alias="Type")
    summary: _Summary = Field(alias="MisconfSummary")
    checks: tuple[_Check, ...] = Field(default=(), alias="Misconfigurations", strict=False)


class TrivyReport(_DTO):
    schema_version: int = Field(alias="SchemaVersion", ge=2, le=2)
    engine: _Engine = Field(alias="Trivy")
    artifact_type: Literal["filesystem"] = Field(alias="ArtifactType")
    artifact_name: Literal["."] = Field(alias="ArtifactName")
    results: tuple[_Row, ...] = Field(default=(), alias="Results", strict=False)


class InvalidTrivyReportError(ValueError):
    """The report cannot be used. No parser error or input is attached."""


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate_field")
    return fields


def _invalid_constant(_: str) -> None:
    raise ValueError("invalid_constant")


def parse_trivy_report(data: bytes | str) -> TrivyReport:
    """Validate the wire format and retain only the target and allowlisted rule text."""
    try:
        document = json.loads(
            data, object_pairs_hook=_unique_fields, parse_constant=_invalid_constant
        )
        return TrivyReport.model_validate(document)
    except ValueError, RecursionError:
        # JSON and Pydantic exceptions retain input, even with hide_input_in_errors.
        pass
    raise InvalidTrivyReportError("invalid_report")


def _inspect_row(
    row: _Row, file: ConfigSourceFile
) -> tuple[list[ConfigFinding], set[CoverageReason]]:
    reasons: set[CoverageReason] = set()
    if file.line_count is None:
        reasons.add("plan_not_refined")
    failures = [item for item in row.checks if item.status == "FAIL"]
    passes = len(row.checks) - len(failures)
    if len(failures) != row.summary.failures or passes not in (0, row.summary.successes):
        reasons.add("inconsistent_summary")
    if row.summary.failures + row.summary.successes == 0:
        reasons.add("unconfirmed_file")
    findings: list[ConfigFinding] = []
    for item in failures:
        start, end = item.cause.start, item.cause.end
        if start is not None or end is not None:
            if (
                start is None
                or end is None
                or file.line_count is None
                or not 1 <= start <= end <= file.line_count
            ):
                reasons.add("invalid_lines")
                start = end = None
        findings.append(
            ConfigFinding(
                rule_id=item.rule_id,
                severity=_SEVERITIES[item.severity],
                path=file.path,
                start_line=start,
                end_line=end,
                title=item.title,
                description=item.description,
                remediation=item.remediation,
            )
        )
    return findings, reasons


def _expected_paths(plan: ConfigScanPlan) -> set[str]:
    return {file.path for file in plan.targets} | {
        s.path for s in plan.skips if s.reason != "not_kubernetes" and scanner_for(s.path)
    }


def failed_trivy_scan(plan: ConfigScanPlan, reason: TrivyFailure) -> ConfigScanResult:
    return _result_without_report(plan, reason)


def unscanned_trivy_plan(plan: ConfigScanPlan) -> ConfigScanResult:
    if plan.targets:
        raise ValueError("unscanned_plan_has_targets")
    return _result_without_report(plan, None)


def _result_without_report(plan: ConfigScanPlan, failure: TrivyFailure | None) -> ConfigScanResult:
    expected = _expected_paths(plan)
    skipped = {s.path for s in plan.skips if s.reason == "file_too_large"} & expected
    reasons: set[CoverageReason] = {s.reason for s in plan.skips if s.reason != "not_kubernetes"}
    if failure is not None:
        reasons.add(failure)
    elif not expected:
        reasons.add("no_targets")
    return ConfigScanResult(
        outcome="failed" if failure is not None or expected else "skipped",
        coverage=ConfigCoverage(
            expected=len(expected),
            checked=0,
            skipped=len(skipped),
            failed=len(expected - skipped),
            reason_codes=tuple(sorted(reasons)),
        ),
    )


def normalize_trivy_report(
    exit_code: int,
    report: TrivyReport | None,
    plan: ConfigScanPlan,
    *,
    diagnostic_paths: Collection[str | None] = (),
) -> ConfigScanResult:
    """Normalize a scan of '.' from the materialized project root with default exit codes."""
    if exit_code != 0:
        return failed_trivy_scan(plan, "trivy_exit")
    if report is None:
        return failed_trivy_scan(plan, "invalid_report")

    files = {file.path: file for file in plan.targets}
    gaps = [skip for skip in plan.skips if skip.reason != "not_kubernetes"]
    expected = _expected_paths(plan)
    skipped = {s.path for s in gaps if s.reason == "file_too_large"} & expected
    blocked = {s.path for s in gaps}
    reasons: set[CoverageReason] = {s.reason for s in gaps}
    if any(scanner_for(s.path) is None for s in gaps):
        blocked.update(path for path in files if scanner_for(path) == "terraform")
    if diagnostic_paths:
        reasons.add("file_diagnostic")
        blocked.update(path for path in diagnostic_paths if path is not None)
        if set(diagnostic_paths) - expected:
            blocked.update(files)

    findings: list[ConfigFinding] = []
    checked: set[str] = set()
    outcome: Outcome
    if not expected:
        reasons.add("no_targets")
        outcome = "skipped"
    else:
        seen: set[str] = set()
        unlocated_failures: set[Scanner] = set()
        for row in report.results:
            file = files.get(row.target)
            if file is None or scanner_for(file.path) != row.scanner:
                reasons.add("unmapped_target")
                if row.summary.failures or any(item.status == "FAIL" for item in row.checks):
                    unlocated_failures.add(row.scanner)
                continue
            seen.add(file.path)
            items, issues = _inspect_row(row, file)
            findings.extend(items)
            if issues:
                reasons.update(issues)
                blocked.add(file.path)
        if files.keys() - seen:
            reasons.add("unconfirmed_file")
        blocked.update(path for path in seen if scanner_for(path) in unlocated_failures)
        checked = seen - blocked
        if checked == expected:
            outcome = "completed"
        elif checked or findings:
            outcome = "partial"
        else:
            outcome = "failed"

    return ConfigScanResult(
        outcome=outcome,
        coverage=ConfigCoverage(
            expected=len(expected),
            checked=len(checked),
            skipped=len(skipped),
            failed=len(expected - checked - skipped),
            reason_codes=tuple(sorted(reasons)),
        ),
        findings=tuple(findings),
    )
