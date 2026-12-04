"""Opt-in code-pilot tests against Semgrep CE, PostgreSQL and RabbitMQ in Compose."""

import asyncio
import json
import os
import re
from collections.abc import Mapping
from uuid import UUID, uuid4

import pytest

from agenticsec.api.project_schemas import CreateRunRequest, RunCoverageResponse, RunReportResponse
from agenticsec.project_runs.jobs import WorkerPool
from agenticsec.project_runs.results import AnalyzerResult, ComponentVersion, Coverage, FileLocation
from agenticsec.project_runs.semgrep_profile import (
    CODE_PILOT,
    SEMGREP_CE_VERSION,
    SEMGREP_RULES,
    SEMGREP_STEP,
)
from agenticsec.project_runs.targets import SourceTreeTarget
from tests.test_project_pipeline_live import (
    CODE_WORKER,
    ROOT,
    Compose,
    RunClient,
    project_scan_stack,
    stack_api,
    upload_snapshot,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("PROJECT_SCAN_TEST_SEMGREP_DOCKER") != "1",
    reason="requires the dedicated Semgrep Compose stack",
)

_FIXTURES = ROOT / "tests/fixtures/semgrep"
_FILE_LIMIT = 4096
_SOURCE_MARKER = "semgrep_live_private_source_0dc9ba"
_CONTROL = {
    "src/control.py": f"import pickle\n\nvalue = pickle.loads(data)  # {_SOURCE_MARKER}\n".encode()
}
_PICKLE = "python_deserialization_rule-pickle"
_ENGINE_KEYS = re.compile(
    r'"(?:check_id|engine_kind|engine_requested|extra|lines|metavars|paths|profiling_results|'
    r'skipped_rules)"\s*:'
)
_TEMP_PATH = re.compile(r"/(?:var/lib/agenticsec/semgrep(?:/|\b)|(?:private/)?(?:tmp|var/tmp)/)")

_LANGUAGE_PROBES = {
    "kotlin": "Probe.kt",
    "swift": "Probe.swift",
    "rust": "probe.rs",
    "scala": "Probe.scala",
}
_RECOGNITION_SCAN = """
import json
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

samples = json.loads(sys.argv[1])
with TemporaryDirectory() as directory:
    root = Path(directory)
    source = root / "source"
    source.mkdir()
    rules = []
    for language, (filename, contents) in samples.items():
        (source / filename).write_text(contents, encoding="utf-8")
        rules.append({
            "id": f"recognize-{language}", "languages": [language],
            "message": "fixture marker", "severity": "INFO", "pattern": "marker()",
        })
    config = root / "recognition.yml"
    config.write_text(json.dumps({"rules": rules}), encoding="utf-8")
    cli = subprocess.run(
        [os.environ["AGENTICSEC_SEMGREP__CLI_PATH"], "scan", "--oss-only", "--json",
         "--strict", "--metrics=off", "--disable-version-check", "--no-rewrite-rule-ids",
         "--no-git-ignore", "--project-root", ".", "--config", str(config), "."],
        cwd=source, check=True, capture_output=True, timeout=30,
        env={
            "HOME": directory, "TMPDIR": directory, "PATH": os.defpath,
            "SEMGREP_SETTINGS_FILE": str(root / "settings.yml"),
            "SEMGREP_LOG_FILE": os.devnull,
        },
    )
    output = json.loads(cli.stdout)
    assert not output["errors"]
    assert not output["skipped_rules"]
    print(json.dumps({
        "version": output["version"],
        "scanned": sorted(output["paths"]["scanned"]),
        "hits": sorted([match["path"], match["check_id"]] for match in output["results"]),
    }))
"""


@pytest.fixture(scope="module")
def semgrep_stack(tmp_path_factory):
    directory = tmp_path_factory.mktemp("project-pipeline-semgrep")
    with project_scan_stack(
        directory,
        pools=(WorkerPool.code,),
        additional_files=(ROOT / "compose.project-scan-code.yml",),
        environment={
            "AGENTICSEC_ENABLED_PROJECT_PROFILES": json.dumps(
                [{"profile_id": "code-pilot", "profile_version": 1}]
            ),
            "AGENTICSEC_PROJECT_RABBITMQ_QUEUE_TTL_MS": "60000",
            "AGENTICSEC_PROJECT_PIPELINE__EXECUTION_LEASE_SECONDS": "30",
            "AGENTICSEC_PROJECT_PIPELINE__RENEW_INTERVAL_SECONDS": "5",
        },
        code_environment={"AGENTICSEC_SEMGREP__WORKSPACE_LIMITS__MAX_FILE_BYTES": str(_FILE_LIMIT)},
    ) as (compose, owner, _other):
        yield compose, owner


@pytest.fixture
async def semgrep_runs(semgrep_stack):
    compose, owner = semgrep_stack
    async with stack_api(compose, owner) as api:
        yield RunClient(api), compose


async def _request(runs: RunClient, files: Mapping[str, bytes]) -> CreateRunRequest:
    snapshot = await upload_snapshot(runs.api, files)
    return CreateRunRequest(
        snapshot_id=snapshot.snapshot_id,
        profile_id=CODE_PILOT.profile_id,
        profile_version=CODE_PILOT.profile_version,
        ci_run_id=uuid4().hex,
    )


def _check_privacy(content: str, surface: str) -> None:
    if (
        _SOURCE_MARKER in content
        or "pickle.loads(data)" in content
        or _ENGINE_KEYS.search(content)
        or _TEMP_PATH.search(content)
    ):
        pytest.fail(f"Private source or Semgrep output in {surface}", pytrace=False)


async def _report(runs: RunClient, compose: Compose, run_id: UUID) -> RunReportResponse:
    response = await runs.report_response(run_id)
    logs = await asyncio.to_thread(compose.run, "logs", "--no-color", "app", CODE_WORKER)
    _check_privacy(response.text, "public report")
    _check_privacy(logs, "service logs")
    assert all(result["schema_version"] == 1 for result in response.json()["results"])
    return RunReportResponse.model_validate_json(response.content)


def _check_provenance(
    report: RunReportResponse, request: CreateRunRequest, run_id: UUID
) -> AnalyzerResult:
    assert report.run_id == run_id
    assert report.snapshot_id == request.snapshot_id
    assert (report.profile_id, report.profile_version) == (
        CODE_PILOT.profile_id,
        CODE_PILOT.profile_version,
    )
    assert not report.omissions
    (result,) = report.results
    assert result.schema_version == 1
    assert result.coverage_detail is not None
    assert result.run_id == run_id and result.snapshot_id == request.snapshot_id
    assert result.analyzer_key == SEMGREP_STEP.analyzer_key and result.target == SourceTreeTarget()
    assert result.provenance == (
        ComponentVersion(kind="tool", name="semgrep", version=SEMGREP_CE_VERSION),
        ComponentVersion(
            kind="rules",
            name=SEMGREP_RULES.bundle_id,
            version=SEMGREP_RULES.version,
            sha256=SEMGREP_RULES.sha256,
        ),
    )
    return result


def _findings(result: AnalyzerResult) -> list[tuple[str, int | None, int | None, str]]:
    observed = []
    for finding in result.findings:
        location = finding.location
        assert isinstance(location, FileLocation)
        observed.append((location.path, location.start_line, location.end_line, finding.rule_id))
    return sorted(observed)


@pytest.mark.parametrize(
    ("files", "expected_hits"),
    [
        pytest.param(
            {
                "src/clean.py": b"import json\nvalue = json.loads(data)\n",
                "src/safe.go": (
                    b'package safe\nimport "crypto/tls"\n'
                    b"var config = tls.Config{MinVersion: tls.VersionTLS13}\n"
                ),
            },
            [],
            id="clean",
        ),
        pytest.param(_CONTROL, [("src/control.py", 3, 3, _PICKLE)], id="positive-control"),
    ],
)
async def test_code_pilot_completes_when_every_source_is_checked(
    semgrep_runs, files, expected_hits
):
    runs, compose = semgrep_runs
    request = await _request(runs, files)
    run_id = await runs.submit(request)
    report = await _report(runs, compose, run_id)
    result = _check_provenance(report, request, run_id)
    assert report.outcome == result.outcome == "completed"
    assert result.reason_code is None
    assert result.coverage == Coverage(
        unit="file", expected=len(files), checked=len(files), skipped=0, failed=0
    )
    assert _findings(result) == expected_hits


async def test_code_pilot_mixed_snapshot_preserves_findings_and_counts_gaps(semgrep_runs):
    runs, compose = semgrep_runs
    sources = {file.name: file.read_bytes() for file in sorted((_FIXTURES / "snapshot").iterdir())}
    sources["decode.py"] = sources["decode.py"].replace(
        b"# noqa: S301 -- static Semgrep fixture", f"# {_SOURCE_MARKER}".encode()
    )
    sources.update(
        {
            "large.py": _CONTROL["src/control.py"] + b"#" * _FILE_LIMIT,
            "vendor/excluded.py": _CONTROL["src/control.py"],
            "notes.txt": b"not a source file",
        }
    )
    request = await _request(runs, sources)
    run_id = await runs.submit(request)
    report = await _report(runs, compose, run_id)
    result = _check_provenance(report, request, run_id)
    assert report.outcome == result.outcome == "partial"
    assert result.reason_code == "incomplete_semgrep_coverage"
    expected = json.loads((_FIXTURES / "expected.json").read_bytes())
    assert result.coverage == Coverage(
        unit="file",
        expected=15,
        checked=len(expected["scanned"]),
        skipped=5,
        failed=0,
        reason_codes=("file_too_large", "no_rules"),
    )
    assert _findings(result) == sorted(tuple(row[:4]) for row in expected["findings"])
    assert sorted({path for path, *_ in _findings(result)}) == expected["scanned"]

    response = await runs.api.get(f"/api/v1/runs/{run_id}/report/coverage")
    coverage = RunCoverageResponse.model_validate_json(response.raise_for_status().content)
    assert coverage.run_id == run_id and coverage.snapshot_id == request.snapshot_id
    (execution,) = coverage.results
    assert (execution.execution_id, execution.result_id) == (result.execution_id, result.result_id)
    detail = execution.coverage_detail
    assert detail == result.coverage_detail
    assert detail is not None and detail.matches(result.coverage)
    assert set(detail.languages) == {
        "c",
        "cpp",
        "csharp",
        "go",
        "java",
        "javascript",
        "php",
        "python",
        "ruby",
        "typescript",
        *_LANGUAGE_PROBES,
    }
    for language, row in detail.languages.items():
        if language in _LANGUAGE_PROBES:
            assert (row.expected, row.checked, row.skipped, row.failed) == (1, 0, 1, 0)
            assert row.reasons["no_rules"].sample_paths == (_LANGUAGE_PROBES[language],)
        elif language == "python":
            assert (row.expected, row.checked, row.skipped, row.failed) == (2, 1, 1, 0)
            assert row.reasons["file_too_large"].sample_paths == ("large.py",)
        else:
            assert (row.expected, row.checked, row.skipped, row.failed) == (1, 1, 0, 0)
            assert not row.reasons
    assert {
        key: (reason.count, reason.sample_paths) for key, reason in detail.policy_exclusions.items()
    } == {
        "unsupported_file_type": (1, ("notes.txt",)),
        "service_directory": (1, ("vendor/excluded.py",)),
    }
    _check_privacy(response.text, "coverage report")

    # Probe these parsers with a temporary local config outside the admitted bundle.
    probes = {lang: (path, sources[path].decode()) for lang, path in _LANGUAGE_PROBES.items()}
    probe = await asyncio.to_thread(
        compose.run,
        "exec",
        "-T",
        CODE_WORKER,
        "python",
        "-c",
        _RECOGNITION_SCAN,
        json.dumps(probes),
    )
    assert json.loads(probe) == {
        "version": SEMGREP_CE_VERSION,
        "scanned": sorted(_LANGUAGE_PROBES.values()),
        "hits": sorted([path, f"recognize-{lang}"] for lang, path in _LANGUAGE_PROBES.items()),
    }


async def test_code_pilot_ci_replay_retains_run_and_report(semgrep_runs):
    runs, compose = semgrep_runs
    request = await _request(runs, _CONTROL)
    run_id = await runs.submit(request)
    original = await _report(runs, compose, run_id)
    result = _check_provenance(original, request, run_id)
    assert original.outcome == result.outcome == "completed"
    assert _findings(result) == [("src/control.py", 3, 3, _PICKLE)]
    assert await runs.submit(request) == run_id
    replayed = await _report(runs, compose, run_id)
    assert replayed == original
