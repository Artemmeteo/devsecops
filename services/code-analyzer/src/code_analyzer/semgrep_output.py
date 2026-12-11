from collections import Counter, defaultdict
from collections.abc import Collection, Iterable, Mapping
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from code_analyzer.models import (
    CoverageDetail,
    LanguageCoverage,
    NormalizedSemgrepOutput,
    ReasonCount,
    ScanCoverage,
    SemgrepFileIssue,
    SemgrepFinding,
    SemgrepRuleText,
    Severity,
)
from code_analyzer.scope import SemgrepSourceInventory

_MAX_COVERAGE_SAMPLE_PATHS = 5


class SemgrepOutputError(ValueError):
    """The CLI response cannot be used. Arguments contain only a stable service code."""


class _WireModel(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="ignore", hide_input_in_errors=True)


class _Position(_WireModel):
    line: int


_SEVERITIES: dict[str, Severity] = {
    "ERROR": "high",
    "WARNING": "medium",
    "INFO": "info",
    "LOW": "low",
    "MEDIUM": "medium",
    "HIGH": "high",
    "CRITICAL": "critical",
    "INVENTORY": "info",
    "EXPERIMENT": "unknown",
}


class _Extra(_WireModel):
    severity: str
    engine_kind: Literal["OSS"] | None = None


class _Match(_WireModel):
    path: str
    check_id: str
    start: _Position
    end: _Position
    extra: _Extra


class _Location(_WireModel):
    path: str


class _Error(_WireModel):
    code: int
    level: Literal["info", "warn", "error"]
    type: str | tuple[Literal["PartialParsing"], tuple[_Location, ...]]
    path: str | None = None
    rule_id: str | None = None


class _RuleRef(_WireModel):
    rule_id: str


class _Skip(_WireModel):
    path: str
    reason: str
    rule_id: str | None = None


class _Paths(_WireModel):
    scanned: tuple[str, ...]
    skipped: tuple[_Skip, ...] = ()


class _FixpointTimeout(_WireModel):
    location: _Location
    rule_id: str | None = None


class _Timing(_WireModel):
    fixpoint_timeouts: tuple[_FixpointTimeout, ...] = ()


class _SemgrepOutput(_WireModel):
    version: Literal["1.187.0"]
    engine_requested: Literal["OSS"] | None = None
    results: tuple[_Match, ...]
    errors: tuple[_Error, ...]
    paths: _Paths
    skipped_rules: tuple[_RuleRef, ...] = ()
    time: _Timing | None = None


def parse_semgrep_output(data: bytes) -> _SemgrepOutput:
    try:
        return _SemgrepOutput.model_validate_json(data)
    except ValidationError:
        pass
    # ValidationError retains the untrusted input even with hide_input_in_errors.
    raise SemgrepOutputError("invalid_semgrep_json")


def inventory_skips(inventory: SemgrepSourceInventory) -> Iterable[SemgrepFileIssue]:
    for file in inventory.files:
        if file.disposition in {"no_rules", "file_too_large"}:
            yield SemgrepFileIssue(file.path, "skipped", (file.disposition,))


def _reason_counts(paths: dict[str, list[str]]) -> dict[str, ReasonCount]:
    # Inventory order is lexicographic, including when a target has a nested root.
    return {
        reason: ReasonCount(
            count=len(files), sample_paths=tuple(files[:_MAX_COVERAGE_SAMPLE_PATHS])
        )
        for reason, files in sorted(paths.items())
    }


def file_coverage_detail(
    inventory: SemgrepSourceInventory, issues: Iterable[SemgrepFileIssue]
) -> CoverageDetail:
    by_path = {issue.path: issue for issue in issues}
    counts: defaultdict[str, Counter[str]] = defaultdict(Counter)
    reasons: defaultdict[str, defaultdict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    exclusions: defaultdict[str, list[str]] = defaultdict(list)
    for file in inventory.files:
        if file.disposition in {"outside_target", "service_directory", "unsupported_file_type"}:
            exclusions[file.disposition].append(file.path)
            continue
        # The inventory gives .h both languages. CE does not identify its parser per path.
        language = "c_or_cpp" if file.languages == ("c", "cpp") else file.languages[0]
        issue = by_path.get(file.path)
        counts[language][issue.status if issue else "checked"] += 1
        if issue:
            for reason in issue.reasons:
                reasons[language][reason].append(file.path)

    return CoverageDetail(
        languages={
            language: LanguageCoverage(
                expected=statuses.total(),
                checked=statuses["checked"],
                skipped=statuses["skipped"],
                failed=statuses["failed"],
                reasons=_reason_counts(reasons[language]),
            )
            for language, statuses in sorted(counts.items())
        },
        policy_exclusions=_reason_counts(exclusions),
    )


_LOCAL_ERRORS = {
    "Syntax error": "parse_error",
    "Lexical error": "parse_error",
    "PartialParsing": "parse_error",
    "Other syntax error": "parse_error",
    "AST builder error": "parse_error",
    "Timeout": "rule_timeout",
    "Fixpoint timeout": "rule_timeout",
    "Too many matches": "too_many_matches",
    "Internal matching error": "analysis_failed",
    "Out of memory": "out_of_memory",
    "Stack overflow": "analysis_failed",
}
_SKIP_REASONS = {
    "exceeded_size_limit": "file_too_large",
    "too_big": "file_too_large",
    "minified": "minified",
    "binary": "binary",
    "excluded_by_config": "engine_excluded",
    "semgrepignore_patterns_match": "engine_excluded",
    "cli_include_flags_do_not_match": "engine_excluded",
    "cli_exclude_flags_match": "engine_excluded",
    "Gitignore_patterns_match": "engine_excluded",
    "Dotfile": "engine_excluded",
    "always_skipped": "engine_excluded",
    "wrong_language": "wrong_language",
    "irrelevant_rule": "irrelevant_rule",
    "Nonexistent_file": "file_unavailable",
    "insufficient_permissions": "file_unavailable",
}


def _check_rule(rule_id: str | None, allowed: set[str]) -> None:
    if rule_id is not None and rule_id not in allowed:
        raise SemgrepOutputError("unknown_rule_id")


def _file_errors(
    output: _SemgrepOutput, exit_code: int, selected: set[str], allowed: set[str]
) -> dict[str, set[str]]:
    failures: defaultdict[str, set[str]] = defaultdict(set)
    # scan normally exits 0. With --error it may exit 1 when findings exist.
    valid_exits = {0}
    if output.results:
        valid_exits.add(1)
    for error in output.errors:
        _check_rule(error.rule_id, allowed)
        paths = {error.path} if error.path is not None else set()
        if isinstance(error.type, tuple):
            paths.update(location.path for location in error.type[1])
            kind = error.type[0]
        else:
            kind = error.type
        reason = _LOCAL_ERRORS.get(kind)
        if reason is None:
            raise SemgrepOutputError("semgrep_engine_error")
        if not paths or not paths <= selected:
            raise SemgrepOutputError("invalid_error_path")
        for path in paths:
            failures[path].add(reason)
        # In strict mode a file diagnostic can determine the process exit code.
        diagnostic_code = 3 if kind in {"PartialParsing", "Syntax error", "Lexical error"} else 2
        if error.code != (0 if error.level == "info" else diagnostic_code):
            raise SemgrepOutputError("inconsistent_error_code")
        if error.level == "error" and exit_code in {0, 1}:
            raise SemgrepOutputError("inconsistent_error_code")
        valid_exits.add(error.code)
    if exit_code not in valid_exits or output.skipped_rules:
        raise SemgrepOutputError("incomplete_semgrep_run")
    if output.time:
        for timeout in output.time.fixpoint_timeouts:
            _check_rule(timeout.rule_id, allowed)
            if timeout.location.path not in selected:
                raise SemgrepOutputError("invalid_error_path")
            failures[timeout.location.path].add("rule_timeout")
    return failures


def normalize_semgrep_output(
    output: _SemgrepOutput,
    exit_code: int,
    inventory: SemgrepSourceInventory,
    allowed_rule_ids: Collection[str],
    *,
    rule_texts: Mapping[str, SemgrepRuleText] | None = None,
) -> NormalizedSemgrepOutput:
    selected = set(inventory.selected_paths)
    scanned = set(output.paths.scanned)
    if not scanned <= selected or len(scanned) != len(output.paths.scanned):
        raise SemgrepOutputError("invalid_scanned_paths")
    allowed = set(allowed_rule_ids)
    failures = _file_errors(output, exit_code, selected, allowed)
    skips: defaultdict[str, set[str]] = defaultdict(set)
    for skip in output.paths.skipped:
        if skip.path not in selected:
            raise SemgrepOutputError("invalid_skipped_path")
        _check_rule(skip.rule_id, allowed)
        if skip.reason == "too_many_matches":
            failures.setdefault(skip.path, set()).add("too_many_matches")
        elif skip.reason == "analysis_failed_parser_or_internal_error":
            failures.setdefault(skip.path, set())
        else:
            skips[skip.path].add(_SKIP_REASONS.get(skip.reason, "unknown_skip"))
    for reasons in failures.values():
        if not reasons:
            reasons.add("analysis_failed")

    findings: list[SemgrepFinding] = []
    for match in output.results:
        if match.path not in scanned:
            raise SemgrepOutputError("invalid_finding_path")
        _check_rule(match.check_id, allowed)
        if not 1 <= match.start.line <= match.end.line:
            raise SemgrepOutputError("invalid_line_range")
        severity = _SEVERITIES.get(match.extra.severity)
        if severity is None:
            raise SemgrepOutputError("unknown_severity")
        text = rule_texts.get(match.check_id) if rule_texts else None
        findings.append(
            SemgrepFinding(
                match.path,
                match.start.line,
                match.end.line,
                match.check_id,
                severity,
                title=text.title if text is not None else None,
                description=text.description if text is not None else None,
            )
        )

    for issue in inventory_skips(inventory):
        skips[issue.path].update(issue.reasons)
    for path in selected - scanned - failures.keys() - skips.keys():
        skips[path].add("unknown_skip")

    issues = tuple(
        SemgrepFileIssue(
            path,
            "failed" if path in failures else "skipped",
            tuple(sorted(failures.get(path, set()) | skips.get(path, set()))),
        )
        for path in sorted(failures.keys() | skips.keys())
    )
    checked = len(scanned - failures.keys() - skips.keys())
    if checked + len(issues) != inventory.expected:
        raise SemgrepOutputError("inconsistent_coverage")
    coverage = ScanCoverage(
        unit="file",
        expected=inventory.expected,
        checked=checked,
        skipped=len(issues) - len(failures),
        failed=len(failures),
        reason_codes=tuple(sorted({reason for issue in issues for reason in issue.reasons})),
    )
    return NormalizedSemgrepOutput(
        tuple(sorted(findings)), coverage, issues, file_coverage_detail(inventory, issues)
    )
