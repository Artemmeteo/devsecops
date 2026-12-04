"""Opt-in config-pilot archive-to-report tests against a private Compose project."""

import json
import os
from collections import Counter
from uuid import uuid4

import pytest

from agenticsec.api.project_schemas import CreateRunRequest, RunReportResponse
from agenticsec.project_runs.jobs import WorkerPool
from agenticsec.project_runs.results import FileLocation
from tests.test_project_pipeline_live import (
    ROOT,
    RunClient,
    project_scan_stack,
    stack_api,
    upload_snapshot,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("PROJECT_SCAN_TEST_TRIVY_DOCKER") != "1",
    reason="requires the Trivy Docker stack",
)

FIXTURES = ROOT / "services/config-analyzer/tests/fixtures/trivy"
INPUTS = FIXTURES / "inputs"
CASES = {
    "clean": {"Dockerfile": "clean/Dockerfile"},
    "dockerfile": {"containers/Dockerfile": "bad/Dockerfile"},
    "kubernetes": {"deploy/pods.yaml": "multi/pods.yaml"},
    "local": {"main.tf": "local/main.tf", "modules/store/main.tf": "local/modules/store/main.tf"},
    "mixed": {"Dockerfile": "bad/Dockerfile", "main.tf": "remote/main.tf"},
}


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    with project_scan_stack(
        tmp_path_factory.mktemp("trivy-pipeline"),
        pools=(WorkerPool.config,),
        additional_files=(ROOT / "compose.project-scan-config.yml",),
        environment={
            "AGENTICSEC_ENABLED_PROJECT_PROFILES": json.dumps(
                [{"profile_id": "config-pilot", "profile_version": 1}]
            )
        },
    ) as resources:
        yield resources


def _check_privacy(output: str, marker: str) -> None:
    for forbidden in (
        marker,
        "FROM alpine:3.22",
        "privileged: true",
        'resource "aws_s3_bucket"',
        "example.invalid/store.git",
        "Falling back to embedded checks",
        "Misconfigurations",
        "CauseMetadata",
        "MisconfSummary",
        "Last USER command",
        "Failed to load module",
    ):
        if forbidden in output:
            pytest.fail("Raw scanner output or fixture contents in report/logs", pytrace=False)


def _expected_findings(case: str):
    golden, target = {
        "clean": ("clean", "Dockerfile"),
        "dockerfile": ("bad", "containers/Dockerfile"),
        "kubernetes": ("multi", "deploy/pods.yaml"),
        "local": ("local", "modules/store/main.tf"),
        "mixed": ("bad", "Dockerfile"),
    }[case]
    rows = json.loads((FIXTURES / "expected" / f"{golden}.json").read_bytes())["Results"]
    return Counter(
        (item["ID"], item["Severity"].lower(), target, cause["StartLine"], cause["EndLine"])
        for row in rows
        for item in row.get("Misconfigurations", [])
        for cause in (item["CauseMetadata"],)
    )


@pytest.mark.parametrize("case", CASES)
async def test_real_config_pilot_report(stack, case):
    compose, token, _ = stack
    marker = f"synthetic-private-{uuid4().hex}"
    files = {
        path: (INPUTS / fixture).read_bytes() + f"# {marker}\n".encode()
        for path, fixture in CASES[case].items()
    }
    async with stack_api(compose, token) as api:
        snapshot = await upload_snapshot(api, files)
        runs = RunClient(api)
        request = CreateRunRequest(
            profile_id="config-pilot",
            profile_version=1,
            ci_run_id=uuid4().hex,
            snapshot_id=snapshot.snapshot_id,
        )
        run = await runs.submit(request)
        response = await runs.report_response(run)
        _check_privacy(response.text, marker)
        report = RunReportResponse.model_validate_json(response.content)
        assert await runs.submit(request) == run
        assert await runs.report(run) == report

    assert (report.run_id, report.snapshot_id, report.profile_id, report.profile_version) == (
        run,
        snapshot.snapshot_id,
        "config-pilot",
        1,
    )
    (result,) = report.results
    assert report.outcome == result.outcome == "partial"
    assert result.analyzer_key == "trivy.config.v0.77.0.embedded.v1"
    coverage = result.coverage
    assert coverage.unit == "file"
    assert (coverage.expected, coverage.checked, coverage.skipped, coverage.failed) == (
        len(CASES[case]),
        1,
        0,
        len(CASES[case]) - 1,
    )
    assert coverage.limitations == ("inline_suppressions_unobservable",)
    assert "inline_suppressions_unobservable" not in coverage.reason_codes
    if coverage.has_full_counts:
        assert coverage.reason_codes == ()
        assert result.reason_code == "inline_suppressions_unobservable"
    else:
        assert result.reason_code == coverage.reason_codes[0]
    if case == "mixed":
        assert "module_external" in coverage.reason_codes
    if case in {"local", "mixed"}:
        assert "unconfirmed_file" in coverage.reason_codes

    assert all(isinstance(f.location, FileLocation) for f in result.findings)
    actual = Counter(
        (f.rule_id, f.severity, f.location.path, f.location.start_line, f.location.end_line)
        for f in result.findings
    )
    assert actual == _expected_findings(case)
    manifest = json.loads((ROOT / "services/config-analyzer/trivy-release.json").read_bytes())
    arch = compose.run("exec", "-T", "project-worker-config", "uname", "-m")
    expected_hash = manifest["linux"][{"aarch64": "arm64", "x86_64": "amd64"}[arch]][
        "binary_sha256"
    ]
    assert [(p.kind, p.name, p.version, p.sha256) for p in result.provenance] == [
        ("tool", "trivy", manifest["version"], expected_hash),
        ("rules", "trivy-embedded-checks", manifest["version"], None),
    ]
    _check_privacy(compose.run("logs", "--no-color"), marker)
