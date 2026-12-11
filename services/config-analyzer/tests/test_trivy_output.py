import json
from pathlib import Path

import pytest

from config_analyzer.models import ConfigScanLimits, ConfigScanPlan, ConfigSourceFile
from config_analyzer.scope import build_scan_plan, refine_scan_plan
from config_analyzer.trivy_output import (
    InvalidTrivyReportError,
    TrivyReport,
    normalize_trivy_report,
    parse_trivy_report,
)

FIXTURES = Path(__file__).parent / "fixtures/trivy"


def plan_for(
    contents: dict[str, bytes], root: str | None = None, max_bytes: int = 1024**2
) -> ConfigScanPlan:
    inventory = [ConfigSourceFile(path=p, size=len(data)) for p, data in contents.items()]
    plan = build_scan_plan(inventory, root, ConfigScanLimits(max_file_bytes=max_bytes))
    return refine_scan_plan(plan, {p: contents[p] for p in plan.materialization_paths})


def fixture_plan(name: str) -> ConfigScanPlan:
    name = name.removesuffix("-all")
    directory = FIXTURES / "inputs" / {"ignored": "bad", "skipped": "clean"}.get(name, name)
    return plan_for(
        {
            p.relative_to(directory).as_posix(): p.read_bytes()
            for p in directory.rglob("*")
            if p.is_file()
        }
    )


def fixture(name: str) -> bytes:
    return (FIXTURES / "expected" / f"{name}.json").read_bytes()


def report(name: str) -> TrivyReport:
    return parse_trivy_report(fixture(name))


@pytest.mark.parametrize(
    ("case", "outcome", "expected", "checked", "findings"),
    [
        ("clean", "completed", 1, 1, 0),
        ("clean-all", "completed", 1, 1, 0),
        ("bad", "completed", 1, 1, 1),
        ("bad-all", "completed", 1, 1, 1),
        ("ignored", "completed", 1, 1, 0),
        ("ignored-all", "completed", 1, 1, 0),
        ("inline", "completed", 1, 1, 0),
        ("multi", "completed", 1, 1, 34),
        ("plain", "skipped", 0, 0, 0),
        ("skipped", "failed", 1, 0, 0),
        ("broken-yaml", "failed", 1, 0, 0),
        ("broken-docker", "failed", 1, 0, 0),
        ("broken-tf", "failed", 1, 0, 0),
        ("remote", "failed", 1, 0, 0),
        ("remote-all", "failed", 1, 0, 0),
        ("valid-tf", "failed", 1, 0, 0),
        ("local", "partial", 2, 1, 8),
    ],
)
def test_release_reports(
    case: str, outcome: str, expected: int, checked: int, findings: int
) -> None:
    result = normalize_trivy_report(0, report(case), fixture_plan(case))
    assert result.outcome == outcome
    assert result.coverage.expected == expected
    assert result.coverage.checked == checked
    assert result.coverage.failed == expected - checked
    assert len(result.findings) == findings


def test_multi_document_locations_and_module_declaration_are_preserved() -> None:
    pods = normalize_trivy_report(0, report("multi"), fixture_plan("multi"))
    assert {f.start_line for f in pods.findings if f.rule_id == "KSV-0017"} == {7, 18}
    local = normalize_trivy_report(0, report("local"), fixture_plan("local"))
    assert {f.path for f in local.findings} == {"modules/store/main.tf"}


@pytest.mark.parametrize(
    ("case", "rule_id", "count"),
    [
        ("bad", "DS-0002", 1),
        ("multi", "KSV-0014", 2),
        ("multi", "KSV-0017", 2),
        ("local", "AWS-0086", 1),
    ],
)
def test_release_failures_include_builtin_rule_text(case: str, rule_id: str, count: int) -> None:
    result = normalize_trivy_report(0, report(case), fixture_plan(case))
    expected = [
        (check["Title"].strip(), check["Description"].strip(), check["Resolution"].strip())
        for row in json.loads(fixture(case))["Results"]
        for check in row.get("Misconfigurations", [])
        if check["ID"] == rule_id and check["Status"] == "FAIL"
    ]
    assert len(expected) == count
    assert [
        (f.title, f.description, f.remediation) for f in result.findings if f.rule_id == rule_id
    ] == expected


def test_empty_results_and_zero_summary_are_not_evidence() -> None:
    document = json.loads(fixture("clean"))
    document["Results"][0]["MisconfSummary"]["Successes"] = 0
    for rows in (document["Results"], []):
        document["Results"] = rows
        parsed = parse_trivy_report(json.dumps(document))
        result = normalize_trivy_report(0, parsed, fixture_plan("clean"))
        assert result.outcome == "failed"
        assert result.coverage.reason_codes == ("unconfirmed_file",)


def test_one_file_diagnostic_preserves_other_checked_files_and_findings() -> None:
    contents = {"app/Dockerfile": b"FROM alpine\nUSER root", "app/sub/Dockerfile": b"FROM alpine"}
    document = json.loads(fixture("bad"))
    document["Results"][0]["Target"] = "app/Dockerfile"
    clean = json.loads(fixture("clean"))["Results"][0]
    clean["Target"] = "app/sub/Dockerfile"
    document["Results"].extend([clean, clean])
    result = normalize_trivy_report(
        0,
        parse_trivy_report(json.dumps(document)),
        plan_for(contents, "app"),
        diagnostic_paths=("app/Dockerfile",),
    )
    assert result.outcome == "partial"
    assert result.coverage.checked == result.coverage.failed == 1
    assert result.coverage.reason_codes == ("file_diagnostic",)
    assert result.findings[0].path == "app/Dockerfile"


@pytest.mark.parametrize("path", ["../Dockerfile", "/Dockerfile", "Pod/private", "app2/Dockerfile"])
def test_unknown_target_cannot_be_recovered_from_basename_or_occurrences(path: str) -> None:
    document = json.loads(fixture("bad"))
    row = document["Results"][0]
    row["Target"] = path
    row["Misconfigurations"][0]["CauseMetadata"]["Occurrences"] = [{"Filename": "Dockerfile"}]
    parsed = parse_trivy_report(json.dumps(document))
    result = normalize_trivy_report(0, parsed, fixture_plan("bad"))
    assert result.outcome == "failed"
    assert result.coverage.checked == 0
    assert not result.findings
    assert path not in result.model_dump_json()


@pytest.mark.parametrize(("start", "end"), [(0, 1), (-1, 2), (3, 2), (1, 4), (2, None)])
def test_invalid_lines_are_discarded_but_confirmed_file_is_retained(
    start: int, end: int | None
) -> None:
    document = json.loads(fixture("bad"))
    document["Results"][0]["Misconfigurations"][0]["CauseMetadata"] = {
        "StartLine": start,
        "EndLine": end,
    }
    parsed = parse_trivy_report(json.dumps(document))
    result = normalize_trivy_report(0, parsed, fixture_plan("bad"))
    assert result.outcome == "partial"
    assert result.coverage.reason_codes == ("invalid_lines",)
    (finding,) = result.findings
    assert finding.start_line is finding.end_line is None
    assert finding.path == "Dockerfile"


def test_missing_coordinates_are_valid_and_unlisted_text_is_discarded() -> None:
    document = json.loads(fixture("bad"))
    check = document["Results"][0]["Misconfigurations"][0]
    check["Message"] = "private-message"
    check["CauseMetadata"] = {
        "Code": {"Lines": [{"Content": "private-code"}]},
        "Resource": "private-resource",
    }
    document["stderr"] = "private-diagnostic"
    parsed = parse_trivy_report(json.dumps(document))
    result = normalize_trivy_report(0, parsed, fixture_plan("bad"))
    assert result.outcome == "completed"
    assert result.findings[0].model_dump(exclude_none=True) == {
        "rule_id": "DS-0002",
        "severity": "high",
        "path": "Dockerfile",
        "title": check["Title"],
        "description": check["Description"],
        "remediation": check["Resolution"],
    }
    assert "private" not in parsed.model_dump_json() + result.model_dump_json()


@pytest.mark.parametrize(
    ("alias", "field", "limit"),
    [
        ("Title", "title", 160),
        ("Description", "description", 1200),
        ("Resolution", "remediation", 400),
    ],
)
def test_rule_text_is_validated_independently(alias: str, field: str, limit: int) -> None:
    document = json.loads(fixture("bad"))
    check = document["Results"][0]["Misconfigurations"][0]
    plan = fixture_plan("bad")
    expected = normalize_trivy_report(0, report("bad"), plan)
    normalized = "é" * (limit - 2) + "\né"
    for raw, value in [
        ("  " + normalized.replace("\n", "\r\n") + "  ", normalized),
        (normalized + "é", None),
        ("  ", None),
        (42, None),
        ({"text": "invalid"}, None),
        ("text\x00", None),
        ("text\t", None),
        ("text\r", None),
        ("text\u202e", None),
    ]:
        check[alias] = raw
        result = normalize_trivy_report(0, parse_trivy_report(json.dumps(document)), plan)
        assert result.outcome == expected.outcome and result.coverage == expected.coverage
        (finding,) = result.findings
        assert finding.model_dump() == expected.findings[0].model_dump() | {field: value}


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (b'"SchemaVersion": 2', b'"SchemaVersion": 2.0'),
        (b'"SchemaVersion": 2', b'"SchemaVersion": 1, "SchemaVersion": 2'),
        (b"0.77.0", b"0.78.0"),
        (b'"Failures": 1', b'"Failures": true'),
        (b'"Successes": 26', b'"Successes": -1'),
        (b'"StartLine": 2', b'"StartLine": "private"'),
        (b"DS-0002", b"private"),
        (b'"HIGH"', b'"private"'),
        (b'"FAIL"', b'"private"'),
        (b'"MisconfSummary"', b'"private"'),
        (b'"Class": "config"', b'"Class": "private"'),
        (b'"Results": [', b'"Results": null, "extra": ['),
    ],
)
def test_invalid_schema_is_rejected_without_retaining_parser_errors(old: bytes, new: bytes) -> None:
    with pytest.raises(InvalidTrivyReportError, match=r"^invalid_report$") as exc:
        parse_trivy_report(fixture("bad").replace(old, new))
    assert exc.value.__cause__ is exc.value.__context__ is None


def test_truncated_report_and_nonzero_exit_are_unusable() -> None:
    with pytest.raises(InvalidTrivyReportError, match=r"^invalid_report$"):
        parse_trivy_report(fixture("bad")[:-10])
    plan = fixture_plan("bad")
    for code, parsed in [(0, None), (1, report("bad")), (7, report("bad"))]:
        result = normalize_trivy_report(code, parsed, plan)
        assert result.outcome == "failed"
        assert not result.findings
        assert result.coverage.failed == 1


def test_context_does_not_inflate_expected_and_large_targets_are_counted_once() -> None:
    contents = {"Dockerfile": b"FROM alpine", "a.tf": b"", "x.tpl": b"", "b.tf": b" " * 20}
    result = normalize_trivy_report(0, report("clean"), plan_for(contents, max_bytes=12))
    assert result.outcome == "partial"
    assert result.coverage.expected == 3
    assert result.coverage.skipped == result.coverage.checked == result.coverage.failed == 1


def test_summary_mismatch_blocks_completion_without_losing_verified_finding() -> None:
    parsed = parse_trivy_report(fixture("bad").replace(b'"Failures": 1', b'"Failures": 2'))
    result = normalize_trivy_report(0, parsed, fixture_plan("bad"))
    assert result.outcome == "partial"
    assert result.coverage.reason_codes == ("inconsistent_summary",)
    assert result.findings[0].start_line == 2


def test_unlocated_failure_is_never_silently_dropped_from_a_completed_scan() -> None:
    document = json.loads(fixture("bad"))
    row = document["Results"][0]
    document["Results"].append({**row, "Target": "private-resource"})
    parsed = parse_trivy_report(json.dumps(document))
    result = normalize_trivy_report(0, parsed, fixture_plan("bad"))
    assert result.outcome == "partial"
    assert len(result.findings) == 1
    assert result.coverage.reason_codes == ("unmapped_target",)
    assert (
        "private-resource" not in repr(parsed) + parsed.model_dump_json() + result.model_dump_json()
    )


def test_wrong_scanner_cannot_confirm_a_path() -> None:
    document = json.loads(fixture("clean"))
    document["Results"][0]["Type"] = "terraform"
    parsed = parse_trivy_report(json.dumps(document))
    result = normalize_trivy_report(0, parsed, fixture_plan("clean"))
    assert result.outcome == "failed"
    assert result.coverage.checked == 0


def test_unrefined_inventory_cannot_confirm_line_numbers_or_full_coverage() -> None:
    plan = build_scan_plan(
        [ConfigSourceFile(path="Dockerfile", size=100)], None, ConfigScanLimits()
    )
    result = normalize_trivy_report(0, report("bad"), plan)
    assert result.outcome == "partial"
    assert result.findings[0].start_line is None
    assert "plan_not_refined" in result.coverage.reason_codes


def test_missing_template_blocks_terraform_without_becoming_a_target() -> None:
    plan = plan_for({"main.tf": b"locals {}", "data.tpl": b" " * 11}, max_bytes=10)
    parsed = parse_trivy_report(
        fixture("valid-tf").replace(b'"Target": "."', b'"Target": "main.tf"')
    )
    result = normalize_trivy_report(0, parsed, plan)
    assert result.coverage.expected == result.coverage.failed == 1
    assert result.coverage.reason_codes == ("file_too_large",)
