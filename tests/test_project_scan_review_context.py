import json
from io import BytesIO
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from config_analyzer.models import ConfigScanLimits
from config_analyzer.ports import ConfigCliResult
from config_analyzer.trivy import TrivyConfigScanner, TrivyConfigSettings
from project_review import models as review
from project_review.application.context import ReviewContextPreparer
from project_review.application.grouping import group_findings

from agenticsec.bootstrap.semgrep_worker import open_semgrep_analyzer
from agenticsec.infrastructure.analyzers import cli
from agenticsec.infrastructure.analyzers.trivy_config import TrivyConfigAnalyzer, TrivyRelease
from agenticsec.infrastructure.analyzers.workspace import WorkspaceLimits
from agenticsec.infrastructure.project_review.project_scan import ProjectScanReportReader
from agenticsec.infrastructure.project_review.snapshot_evidence import SnapshotEvidenceReader
from agenticsec.project_inputs.local_reader import LocalSnapshotReader, project_snapshot_store
from agenticsec.project_runs.planning import plan_run
from agenticsec.project_runs.profiles import AnalyzerProfile
from agenticsec.project_runs.project_pilot_profile import BETTERLEAKS_STEP
from agenticsec.project_runs.queries import RunReportProjection
from agenticsec.project_runs.results import (
    AnalyzerResult,
    Coverage,
    FileLocation,
    Finding,
    FindingContext,
)
from agenticsec.project_runs.semgrep_profile import SEMGREP_STEP
from agenticsec.project_runs.targets import SourceTreeTarget, target_id
from agenticsec.project_runs.trivy_profile import TRIVY_CONFIG
from tests.test_analyzer_workspace import FakeSnapshot
from tests.test_project_review_report_reader import FakeQueries
from tests.test_trivy_config_analyzer import FIXTURES as TRIVY

FIXTURES = Path(__file__).parent / "fixtures"
DEMO = FIXTURES / "project_demo_acceptance"


@pytest.fixture
def demo_files() -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in (DEMO / "input").iterdir()}


@pytest.fixture
async def scan_projection(tmp_path, monkeypatch, demo_files):
    snapshot = FakeSnapshot(demo_files)
    profile = AnalyzerProfile(
        profile_id="demo", profile_version=1, steps=(TRIVY_CONFIG, SEMGREP_STEP)
    )
    plan = plan_run("demo", uuid4(), snapshot.manifest, profile)
    config_job, code_job = plan.jobs

    docker, pods = [
        json.loads((TRIVY / "expected" / f"{case}.json").read_bytes()) for case in ("bad", "multi")
    ]
    docker["Results"].extend(pods["Results"])

    async def trivy_cli(argv, *, cwd, env, limits):
        for case, path in (("bad", "Dockerfile"), ("multi", "pods.yaml")):
            assert (cwd / path).read_bytes() == (TRIVY / "inputs" / case / path).read_bytes()
        return ConfigCliResult(exit_code=0, stdout=json.dumps(docker).encode(), stderr=b"")

    config = TrivyConfigAnalyzer(
        TrivyConfigScanner(
            AsyncMock(run=trivy_cli), TrivyConfigSettings(executable=tmp_path / "trivy")
        ),
        staging_root=tmp_path,
        limits=ConfigScanLimits(),
        release=TrivyRelease(binary_sha256="a" * 64),
    )
    trivy = await config.analyze(config_job, snapshot, attempt_id=uuid4(), result_id=uuid4())

    async def semgrep_cli(argv, *, cwd, env, limits):
        if argv[1:] == ["--version"]:
            return cli.CliResult(0, b"1.187.0", b"")
        path = "legacy_tls.go"
        assert (cwd / path).read_bytes() == (FIXTURES / "semgrep/snapshot/settings.go").read_bytes()
        golden = json.loads((FIXTURES / "semgrep/expected.json").read_bytes())
        raw = {
            "version": golden["version"],
            "errors": [],
            "paths": {"scanned": [path]},
            "results": [
                {
                    "path": path,
                    "start": {"line": start},
                    "end": {"line": end},
                    "check_id": rule,
                    "extra": {
                        "severity": "WARNING",
                        "engine_kind": engine,
                        "message": "untrusted CLI message",
                    },
                }
                for name, start, end, rule, engine in golden["findings"]
                if name == "settings.go"
            ],
        }
        return cli.CliResult(0, json.dumps(raw).encode(), b"")

    monkeypatch.setattr(cli, "run_cli", semgrep_cli)
    async with open_semgrep_analyzer(
        cli_path=tmp_path / "semgrep",
        staging_root=tmp_path,
        cli_limits=cli.CliLimits(),
        workspace_limits=WorkspaceLimits(),
    ) as code:
        semgrep = await code.analyze(code_job, snapshot, attempt_id=uuid4(), result_id=uuid4())

    stored = []
    for result in (trivy, semgrep):
        path = tmp_path / f"{result.result_id}.json"
        path.write_text(result.model_dump_json())
        loaded = AnalyzerResult.model_validate_json(path.read_bytes())
        assert loaded == result
        stored.append(loaded)
    assert (trivy.outcome, trivy.coverage.checked) == ("partial", 2)
    assert (semgrep.outcome, semgrep.coverage.checked) == ("completed", 1)
    return RunReportProjection(
        project_id="demo",
        profile_id=profile.profile_id,
        profile_version=1,
        run_id=plan.run_id,
        snapshot_id=plan.snapshot_id,
        outcome="partial",
        results=tuple(stored),
        omissions=(),
    )


async def read_report(projection):
    report = await ProjectScanReportReader(FakeQueries(projection)).get_report(
        projection.run_id, {"demo"}
    )
    assert isinstance(report, review.ReviewReport)
    return report


async def test_prepares_stored_semgrep_and_trivy_findings_from_the_scanned_snapshot(
    tmp_path, scan_projection, demo_files
):
    project = scan_projection.project_id
    store = project_snapshot_store(tmp_path, project)
    snapshot_id = store.build(project, [(path, BytesIO(data)) for path, data in demo_files.items()])
    assert snapshot_id == scan_projection.snapshot_id
    other_id = store.build(
        project,
        [(path, BytesIO(b"other snapshot\n" * 24)) for path in ("legacy_tls.go", "pods.yaml")],
    )
    assert other_id != snapshot_id

    report = await read_report(scan_projection)
    assert report.scan.snapshot_id == snapshot_id
    groups = group_findings(report)
    preparer = ReviewContextPreparer(
        SnapshotEvidenceReader(LocalSnapshotReader(tmp_path, {project}))
    )
    for analyzer, rule, path, start, end, first, last in (
        (SEMGREP_STEP.analyzer_key, "go_crypto_rule-tlsversion", "legacy_tls.go", 9, 9, 7, 11),
        (TRIVY_CONFIG.analyzer_key, "KSV-0014", "pods.yaml", 7, 10, 5, 12),
    ):
        (result,) = (r for r in scan_projection.results if r.analyzer_key == analyzer)
        (stored,) = (
            f
            for f in result.findings
            if f.rule_id == rule
            and f.location == FileLocation(path=path, start_line=start, end_line=end)
        )
        ref = review.FindingRef(
            execution_id=result.execution_id,
            result_id=result.result_id,
            finding_id=stored.finding_id,
        )
        (group,) = (g for g in groups if ref in g.source_refs)
        prepared = await preparer.prepare(report.scan, group)

        assert prepared.insufficient_context == ()
        (item,) = prepared.findings
        assert item.finding.ref == ref
        assert stored.context is not None and stored.context.description
        assert item.finding.context.description == stored.context.description
        assert item.excerpt.ref == review.ExcerptRef(
            finding_ref=ref, path=path, start_line=first, end_line=last
        )
        expected_lines = demo_files[path].decode().splitlines()[first - 1 : last]
        assert item.excerpt.text == "\n".join(expected_lines)


async def test_prepares_betterleaks_rule_and_unmasked_synthetic_match(tmp_path):
    path = "src/demo.txt"
    marker = "    marker = 'synthetic-only-fixture'"
    lines = ["outside", "before", "near", marker, "after", "next", "outside"]
    store = project_snapshot_store(tmp_path, "demo")
    snapshot_id = store.build("demo", [(path, BytesIO("\n".join(lines).encode()))])
    target = SourceTreeTarget()
    finding = Finding(
        finding_id=uuid4(),
        rule_id="fixture-marker",
        severity="high",
        location=FileLocation(path=path, start_line=4, end_line=4),
        context=FindingContext(origin="rule_bundle", description="Synthetic marker in a file"),
    )
    result = AnalyzerResult(
        result_id=uuid4(),
        run_id=uuid4(),
        execution_id=uuid4(),
        attempt_id=uuid4(),
        snapshot_id=snapshot_id,
        analyzer_key=BETTERLEAKS_STEP.analyzer_key,
        target=target,
        target_id=target_id(target),
        outcome="completed",
        findings=(finding,),
        coverage=Coverage(unit="file", expected=1, checked=1, skipped=0, failed=0),
    )
    stored = AnalyzerResult.model_validate_json(result.model_dump_json())
    projection = RunReportProjection(
        project_id="demo",
        profile_id="demo",
        profile_version=1,
        run_id=stored.run_id,
        snapshot_id=snapshot_id,
        outcome="completed",
        results=(stored,),
        omissions=(),
    )
    report = await read_report(projection)
    assert report.scan.snapshot_id == stored.snapshot_id == snapshot_id
    (group,) = group_findings(report)
    reader = SnapshotEvidenceReader(LocalSnapshotReader(tmp_path, {"demo"}))
    prepared = await ReviewContextPreparer(reader).prepare(report.scan, group)

    assert prepared.insufficient_context == ()
    (item,) = prepared.findings
    ref = review.FindingRef(
        execution_id=result.execution_id, result_id=result.result_id, finding_id=finding.finding_id
    )
    assert item.finding.ref == ref
    assert item.finding.status == "rule_match_not_validated"
    assert item.finding.context.origin == "rule_bundle"
    assert item.finding.context.description == "Synthetic marker in a file"
    assert item.excerpt.ref == review.ExcerptRef(
        finding_ref=ref, path=path, start_line=2, end_line=6
    )
    assert item.excerpt.text == f"before\nnear\n{marker}\nafter\nnext"


async def test_stored_context_preserves_legacy_refs_coverage_and_groups(scan_projection):
    report = await read_report(scan_projection)
    old = json.loads(scan_projection.model_dump_json())
    for result in old["results"]:
        for finding in result["findings"]:
            finding.pop("context", None)
    legacy = await read_report(RunReportProjection.model_validate_json(json.dumps(old)))
    assert len(report.executions) == 2
    for execution, previous, stored in zip(
        report.executions, legacy.executions, scan_projection.results, strict=True
    ):
        assert execution.coverage == previous.coverage
        assert [f.ref for f in execution.findings] == [
            review.FindingRef(
                execution_id=stored.execution_id,
                result_id=stored.result_id,
                finding_id=f.finding_id,
            )
            for f in stored.findings
        ]
        assert all(f.context is None for f in previous.findings)
    assert [(g.group_id, g.source_refs) for g in group_findings(report)] == [
        (g.group_id, g.source_refs) for g in group_findings(legacy)
    ]


async def test_demo_rule_text_and_pod_coordinates_reach_verifier(
    scan_projection, demo_files, tmp_path
):
    pytest.importorskip("pydantic_ai", reason="requires project-review-llm")
    from project_review.application.budget import (
        InMemoryReviewBudgetLedger,
        ReviewBudget,
        ReviewBudgetLimits,
    )
    from project_review.infrastructure.agents.evidence import PydanticAIContextEvidenceVerifier
    from project_review.infrastructure.agents.settings import RoleModelSettings
    from pydantic_ai.messages import ModelRequest, ModelResponse, ToolCallPart, UserPromptPart
    from pydantic_ai.models.function import FunctionModel

    seen = {}

    def model(messages, info):
        assert not info.function_tools
        (prompt,) = (
            p
            for m in messages
            if isinstance(m, ModelRequest)
            for p in m.parts
            if isinstance(p, UserPromptPart)
        )
        (finding,) = json.loads(prompt.content)["findings"]
        location = finding["location"]
        seen[finding["rule_id"], location["path"], location["start_line"], location["end_line"]] = (
            finding["context"]
        )
        return ModelResponse(
            parts=[
                ToolCallPart(
                    info.output_tools[0].name,
                    {
                        "assessments": [
                            {
                                "ref": "f1",
                                "verdict": "supported",
                                "rationale": "Fixture evidence",
                                "excerpt_id": finding["source_excerpt"]["excerpt_id"],
                            }
                        ],
                    },
                )
            ]
        )

    verifier = PydanticAIContextEvidenceVerifier(
        FunctionModel(model),
        RoleModelSettings(provider="education_gateway", model_id="fixture", prompt_version=3),
    )
    expected = json.loads((DEMO / "expected.json").read_bytes())["findings"]
    rule_ids = {row["rule_id"] for row in expected}
    report = await read_report(scan_projection)
    project = report.scan.project_id
    store = project_snapshot_store(tmp_path, project)
    assert (
        store.build(project, [(path, BytesIO(data)) for path, data in demo_files.items()])
        == report.scan.snapshot_id
    )
    preparer = ReviewContextPreparer(
        SnapshotEvidenceReader(LocalSnapshotReader(tmp_path, {project}))
    )
    limits = ReviewBudgetLimits()
    budget = ReviewBudget(InMemoryReviewBudgetLedger(uuid4(), limits), limits)
    for group in group_findings(report):
        if group.findings[0].rule_id in rule_ids:
            prepared = await preparer.prepare(report.scan, group)
            verdicts, _ = await verifier.verify(prepared.findings, budget=budget)
            assert tuple(verdict.finding_ref for verdict in verdicts) == group.source_refs
    assert set(seen) == {
        (r["rule_id"], r["path"], r["start_line"], r["end_line"]) for r in expected
    }
    for (rule, *_), context in seen.items():
        if rule.startswith("go_"):
            assert context["origin"] == "rule_bundle"
            prefix = (
                "TLS versions 1.1 and 1.0"
                if rule.endswith("tlsversion")
                else "The application is generating an RSA key"
            )
            assert context["description"].startswith(prefix)
        else:
            assert context["origin"] == "scanner_rule"
            if rule == "KSV-0014":
                assert context["description"].startswith("An immutable root file system")
                assert "readOnlyRootFilesystem" in context["remediation"]
            elif rule == "DS-0002":
                assert "non-root users" in context["description"]
