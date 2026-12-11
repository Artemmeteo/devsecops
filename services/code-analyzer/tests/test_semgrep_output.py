import json
import traceback
from collections.abc import MutableMapping

import pytest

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
from code_analyzer.scope import SemgrepSource, SemgrepSourceInventory
from code_analyzer.semgrep_output import (
    SemgrepOutputError,
    normalize_semgrep_output,
    parse_semgrep_output,
)


def report() -> dict[str, object]:
    return {
        "version": "1.187.0",
        "engine_requested": "OSS",
        "results": [],
        "errors": [],
        "paths": {"scanned": ["a.go", "b.go"]},
        "skipped_rules": [],
    }


def finding(severity: str = "WARNING", **extra: object) -> dict[str, object]:
    return {
        "path": "b.go",
        "check_id": "tls",
        "start": {"line": 2, "col": 5, "offset": 7},
        "end": {"line": 3, "col": 8, "offset": 19},
        "extra": {"severity": severity, "engine_kind": "OSS", **extra},
    }


INVENTORY = SemgrepSourceInventory(
    (
        SemgrepSource("a.go", 64, ("go",), "selected"),
        SemgrepSource("b.go", 64, ("go",), "selected"),
        SemgrepSource("c.go", 64, (), "outside_target"),
    )
)


def normalize(
    raw: dict[str, object], exit_code: int = 0, inventory: SemgrepSourceInventory = INVENTORY
) -> NormalizedSemgrepOutput:
    parsed = parse_semgrep_output(json.dumps(raw).encode())
    return normalize_semgrep_output(parsed, exit_code, inventory, {"tls"})


def test_clean_scan_accounts_for_every_expected_file() -> None:
    result = normalize(report())
    assert result.outcome == "completed"
    assert result.findings == result.file_issues == ()
    assert result.coverage == ScanCoverage(unit="file", expected=2, checked=2, skipped=0, failed=0)
    assert result.coverage_detail == CoverageDetail(
        languages={"go": LanguageCoverage(expected=2, checked=2, skipped=0, failed=0, reasons={})},
        policy_exclusions={"outside_target": ReasonCount(1, ("c.go",))},
    )
    assert result.coverage.is_complete


@pytest.mark.parametrize("exit_code", [0, 1])
@pytest.mark.parametrize(
    ("raw", "severity"), [("ERROR", "high"), ("WARNING", "medium"), ("INFO", "info")]
)
def test_returns_only_normalized_finding_fields(
    exit_code: int, raw: str, severity: Severity
) -> None:
    result = normalize(report() | {"results": [finding(raw)]}, exit_code)
    assert result.findings == (SemgrepFinding("b.go", 2, 3, "tls", severity),)
    assert result.outcome == "completed"


def test_orders_findings_by_path_and_line() -> None:
    result = normalize(
        report()
        | {
            "results": [
                finding() | {"start": {"line": 4}, "end": {"line": 4}},
                finding("INFO") | {"path": "a.go"},
                finding(),
            ],
        }
    )

    assert result.findings == (
        SemgrepFinding("a.go", 2, 3, "tls", "info"),
        SemgrepFinding("b.go", 2, 3, "tls", "medium"),
        SemgrepFinding("b.go", 4, 4, "tls", "medium"),
    )


@pytest.mark.parametrize(
    ("fields", "code"),
    [
        ({"path": "../b.go"}, "invalid_finding_path"),
        ({"path": "c.go"}, "invalid_finding_path"),
        ({"check_id": "foreign"}, "unknown_rule_id"),
        ({"start": {"line": 0}}, "invalid_line_range"),
        ({"end": {"line": 1}}, "invalid_line_range"),
        ({"extra": {"severity": "invalid"}}, "unknown_severity"),
    ],
)
def test_invalid_finding_rejects_the_whole_response(fields: dict[str, object], code: str) -> None:
    raw = report() | {"results": [finding(), finding() | fields]}
    with pytest.raises(SemgrepOutputError, match=f"^{code}$"):
        normalize_semgrep_output(
            parse_semgrep_output(json.dumps(raw).encode()),
            0,
            INVENTORY,
            {"tls"},
            rule_texts={"tls": SemgrepRuleText("TLS title"), "foreign": SemgrepRuleText("Other")},
        )


@pytest.mark.parametrize("exit_code", [0, 3])
def test_partial_parse_failure_wins_over_scanned_and_duplicate_skip(exit_code: int) -> None:
    raw = report()
    raw["results"] = [finding()]
    raw["paths"] = {
        "scanned": ["a.go", "b.go"],
        "skipped": [{"path": "a.go", "reason": "analysis_failed_parser_or_internal_error"}],
    }
    raw["errors"] = [
        {
            "type": ["PartialParsing", [{"path": "a.go", "start": {"line": 1}}]],
            "code": 3,
            "level": "warn",
            "path": "a.go",
            "spans": [{"file": "a.go", "start": {"line": 1}}],
        }
    ]
    result = normalize(raw, exit_code)
    assert result.outcome == "partial"
    assert result.coverage == ScanCoverage(
        unit="file", expected=2, checked=1, skipped=0, failed=1, reason_codes=("parse_error",)
    )
    assert result.coverage_detail.matches(result.coverage)
    assert result.file_issues == (SemgrepFileIssue("a.go", "failed", ("parse_error",)),)
    assert result.findings == (SemgrepFinding("b.go", 2, 3, "tls", "medium"),)


def test_timeout_on_scanned_file_preserves_findings_and_counts_file_only_once() -> None:
    raw = report()
    raw["errors"] = [
        {"type": "Timeout", "code": 2, "level": "warn", "path": "b.go", "rule_id": "tls"}
    ]
    raw["paths"] = {
        "scanned": ["a.go", "b.go"],
        "skipped": [{"path": "b.go", "reason": "analysis_failed_parser_or_internal_error"}],
    }
    raw["results"] = [finding()]
    result = normalize(raw, 2)
    assert result.outcome == "partial"
    assert result.coverage == ScanCoverage(
        unit="file", expected=2, checked=1, skipped=0, failed=1, reason_codes=("rule_timeout",)
    )
    assert result.file_issues == (SemgrepFileIssue("b.go", "failed", ("rule_timeout",)),)
    assert result.findings == (SemgrepFinding("b.go", 2, 3, "tls", "medium"),)


def test_fixpoint_timeout_in_timing_alone_reduces_coverage() -> None:
    raw = report()
    raw["time"] = {"fixpoint_timeouts": [{"location": {"path": "a.go"}, "rule_id": "tls"}]}
    result = normalize(raw)
    assert result.coverage.checked == result.coverage.failed == 1
    assert result.file_issues == (SemgrepFileIssue("a.go", "failed", ("rule_timeout",)),)


def test_match_limit_is_attributed_to_the_file_in_strict_mode() -> None:
    raw = report()
    raw["errors"] = [
        {"code": 2, "level": "warn", "type": "Too many matches", "path": "a.go", "rule_id": "tls"}
    ]
    result = normalize(raw, 2)
    assert result.file_issues == (SemgrepFileIssue("a.go", "failed", ("too_many_matches",)),)
    assert result.coverage.checked == 1


def test_reconciles_unexplained_engine_and_inventory_skips() -> None:
    raw = report()
    raw["paths"] = {"scanned": [], "skipped": [{"path": "a.go", "reason": "exceeded_size_limit"}]}
    inventory = SemgrepSourceInventory(
        (
            *INVENTORY.files,
            SemgrepSource("d.rs", 10, ("rust",), "no_rules"),
            SemgrepSource("e.go", 200, ("go",), "file_too_large"),
        )
    )
    result = normalize(raw, inventory=inventory)
    assert result.outcome == "partial"
    assert result.coverage.expected == result.coverage.skipped == 4
    assert result.coverage.checked == result.coverage.failed == 0
    assert result.file_issues == (
        SemgrepFileIssue("a.go", "skipped", ("file_too_large",)),
        SemgrepFileIssue("b.go", "skipped", ("unknown_skip",)),
        SemgrepFileIssue("d.rs", "skipped", ("no_rules",)),
        SemgrepFileIssue("e.go", "skipped", ("file_too_large",)),
    )


def test_skip_details_alone_explain_a_file_failure_and_sanitize_an_unknown_reason() -> None:
    raw = report()
    raw["paths"] = {
        "scanned": ["a.go", "b.go"],
        "skipped": [
            {"path": "b.go", "reason": "analysis_failed_parser_or_internal_error"},
            {"path": "a.go", "reason": "private-marker"},
        ],
    }
    result = normalize(raw)
    assert result.file_issues == (
        SemgrepFileIssue("a.go", "skipped", ("unknown_skip",)),
        SemgrepFileIssue("b.go", "failed", ("analysis_failed",)),
    )
    assert result.coverage.checked == 0
    assert result.coverage.skipped == result.coverage.failed == 1
    go = result.coverage_detail.languages["go"]
    assert (go.expected, go.checked, go.skipped, go.failed) == (2, 0, 1, 1)
    assert go.reasons["unknown_skip"].sample_paths == ("a.go",)
    assert go.reasons["analysis_failed"].sample_paths == ("b.go",)
    assert result.coverage_detail.policy_exclusions["outside_target"].sample_paths == ("c.go",)


def test_shared_headers_are_counted_once_and_reason_samples_are_bounded() -> None:
    paths = [f"include/{i}.h" for i in range(8)]
    excluded = [f"vendor/{i}.h" for i in range(6)]
    inventory = SemgrepSourceInventory(
        tuple(SemgrepSource(path, 8, ("c", "cpp"), "selected") for path in paths)
        + tuple(SemgrepSource(path, 8, (), "service_directory") for path in excluded)
    )
    result = normalize(report() | {"paths": {"scanned": [paths[-1]]}}, inventory=inventory)
    assert result.coverage_detail.matches(result.coverage)
    assert set(result.coverage_detail.languages) == {"c_or_cpp"}
    row = result.coverage_detail.languages["c_or_cpp"]
    assert (row.expected, row.checked, row.skipped, row.failed) == (8, 1, 7, 0)
    assert row.reasons["unknown_skip"].count == 7
    assert row.reasons["unknown_skip"].sample_paths == tuple(paths[:5])
    assert result.coverage_detail.policy_exclusions["service_directory"] == ReasonCount(
        6, tuple(excluded[:5])
    )


def test_coverage_detail_keeps_read_only_snapshots_of_input_mappings() -> None:
    reason = ReasonCount(1, ("a.go",))
    reasons = {"parse_error": reason}
    go = LanguageCoverage(expected=1, checked=0, skipped=0, failed=1, reasons=reasons)
    languages = {"go": go}
    exclusions = {"outside_target": ReasonCount(1, ("c.go",))}
    detail = CoverageDetail(languages, exclusions)

    reasons.clear()
    languages.clear()
    exclusions.clear()

    assert detail.languages["go"].reasons == {"parse_error": reason}
    assert detail.policy_exclusions == {"outside_target": ReasonCount(1, ("c.go",))}
    for mapping in (detail.languages, detail.policy_exclusions, go.reasons):
        assert not isinstance(mapping, MutableMapping)


@pytest.mark.parametrize(
    ("raw", "exit_code"),
    [
        ({}, 1),
        ({}, 2),
        ({}, 3),
        ({"results": [finding()]}, -9),
        ({"errors": [{"code": 2, "level": "error", "type": "Fatal error", "path": "a.go"}]}, 0),
        ({"errors": [{"code": 2, "level": "error", "type": "Fatal error"}]}, 2),
        ({"errors": [{"code": 2, "level": "warn", "type": "Timeout"}]}, 0),
        ({"errors": [{"code": 7, "level": "warn", "type": "Timeout", "path": "a.go"}]}, 0),
        ({"errors": [{"code": 2, "level": "error", "type": "Timeout", "path": "a.go"}]}, 0),
        ({"paths": {"scanned": ["c.go"]}}, 0),
        ({"paths": {"scanned": ["a.go", "a.go"]}}, 0),
        ({"paths": {"scanned": [], "skipped": [{"path": "other", "reason": "binary"}]}}, 0),
        ({"paths": {"scanned": []}, "results": [finding()]}, 0),
        ({"skipped_rules": [{"rule_id": "tls"}]}, 0),
    ],
)
def test_unusable_run_cannot_be_reported_as_empty_or_partial(
    raw: dict[str, object], exit_code: int
) -> None:
    with pytest.raises(SemgrepOutputError):
        normalize(report() | raw, exit_code)


def test_inconsistent_inventory_totals_are_rejected() -> None:
    with pytest.raises(SemgrepOutputError, match="inconsistent_coverage"):
        normalize(
            report(), inventory=SemgrepSourceInventory((*INVENTORY.files, INVENTORY.files[0]))
        )


@pytest.mark.parametrize(
    "payload",
    [
        b'{"results":[{"extra":{"message":"private-marker"}}',
        json.dumps(report() | {"version": "private-marker"}).encode(),
        json.dumps(report() | {"paths": {"scanned": "private-marker"}}).encode(),
    ],
)
def test_parser_failure_discards_raw_validation_error(
    payload: bytes, caplog: pytest.LogCaptureFixture
) -> None:
    with pytest.raises(SemgrepOutputError, match=r"^invalid_semgrep_json$") as caught:
        parse_semgrep_output(payload)
    assert caught.value.__context__ is None
    assert "private-marker" not in "".join(traceback.format_exception(caught.value))
    assert "private-marker" not in caplog.text


def test_diagnostics_and_match_content_stay_out_of_results_and_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    marker = "private-marker"
    hit = finding(
        lines=marker,
        metavars={"$X": {"abstract_content": marker}},
        message=marker,
        metadata={"description": marker},
    )
    raw = report() | {"stderr": marker, "results": [hit]}
    raw["errors"] = [
        {
            "type": "Syntax error",
            "level": "warn",
            "code": 3,
            "path": "a.go",
            "message": marker,
            "long_msg": marker,
            "spans": [{"context": marker}],
        }
    ]
    raw["paths"] = {
        "scanned": ["a.go", "b.go"],
        "skipped": [{"path": "a.go", "reason": "binary", "details": marker}],
    }
    parsed = parse_semgrep_output(json.dumps(raw).encode())
    result = normalize_semgrep_output(
        parsed,
        0,
        INVENTORY,
        {"tls"},
        rule_texts={"tls": SemgrepRuleText(title="TLS title", description="Pinned description")},
    )
    (match,) = result.findings
    assert (match.title, match.description) == ("TLS title", "Pinned description")
    assert marker not in parsed.model_dump_json()
    assert marker not in repr(result)
    assert marker not in caplog.text
