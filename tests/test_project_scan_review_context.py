import json
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from config_analyzer.models import ConfigScanLimits
from config_analyzer.ports import ConfigCliResult
from config_analyzer.trivy import TrivyConfigScanner, TrivyConfigSettings
from project_review import models as review
from project_review.application.grouping import group_findings

from agenticsec.bootstrap.semgrep_worker import open_semgrep_analyzer
from agenticsec.infrastructure.analyzers import cli
from agenticsec.infrastructure.analyzers.trivy_config import TrivyConfigAnalyzer, TrivyRelease
from agenticsec.infrastructure.analyzers.workspace import WorkspaceLimits
from agenticsec.infrastructure.project_review.project_scan import ProjectScanReportReader
from agenticsec.project_runs.planning import plan_run
from agenticsec.project_runs.profiles import AnalyzerProfile
from agenticsec.project_runs.queries import RunReportProjection
from agenticsec.project_runs.results import AnalyzerResult
from agenticsec.project_runs.semgrep_profile import SEMGREP_STEP
from agenticsec.project_runs.trivy_profile import TRIVY_CONFIG
from tests.test_analyzer_workspace import FakeSnapshot
from tests.test_project_review_report_reader import FakeQueries
from tests.test_trivy_config_analyzer import FIXTURES as TRIVY

FIXTURES = Path(__file__).parent / "fixtures"
DEMO = FIXTURES / "project_demo_acceptance"


@pytest.fixture
async def scan_projection(tmp_path, monkeypatch):
    snapshot = FakeSnapshot({p.name: p.read_bytes() for p in (DEMO / "input").iterdir()})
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


async def test_demo_rule_text_and_pod_coordinates_reach_verifier(scan_projection):
    pytest.importorskip("pydantic_ai", reason="requires project-review-llm")
    from project_review.infrastructure.agents.evidence import PydanticAIEvidenceVerifier
    from project_review.infrastructure.agents.settings import RoleModelSettings
    from pydantic_ai.messages import ModelRequest, ModelResponse, ToolCallPart, ToolReturnPart
    from pydantic_ai.models.function import FunctionModel

    seen = {}

    def model(messages, info):
        returns = [
            p
            for m in messages
            if isinstance(m, ModelRequest)
            for p in m.parts
            if isinstance(p, ToolReturnPart)
        ]
        if not returns:
            return ModelResponse(parts=[ToolCallPart("get_finding", {"ref": "f1"})])
        (reply,) = returns
        finding = reply.content
        location = finding["location"]
        seen[finding["rule_id"], location["path"], location["start_line"], location["end_line"]] = (
            finding["context"]
        )
        return ModelResponse(
            parts=[
                ToolCallPart(
                    info.output_tools[0].name,
                    {
                        "verdict": "supported",
                        "rationale": "Fixture evidence",
                        "finding_refs": ["f1"],
                    },
                )
            ]
        )

    verifier = PydanticAIEvidenceVerifier(
        FunctionModel(model),
        RoleModelSettings(provider="education_gateway", model_id="fixture", prompt_version=1),
    )
    expected = json.loads((DEMO / "expected.json").read_bytes())["findings"]
    rule_ids = {row["rule_id"] for row in expected}
    for group in group_findings(await read_report(scan_projection)):
        if group.findings[0].rule_id in rule_ids:
            verdict, _ = await verifier.verify(group, None)
            assert verdict.finding_refs == group.source_refs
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
