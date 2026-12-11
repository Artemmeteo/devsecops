import asyncio
import json
import os
import sys
from hashlib import sha256
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import UUID

import pytest

from agenticsec.application.ports.project_scan import TransientAnalysisError
from agenticsec.bootstrap.analyzer_catalog import build_analyzer_catalog
from agenticsec.bootstrap.semgrep_worker import open_semgrep_analyzer
from agenticsec.config import Settings
from agenticsec.infrastructure.analyzers.cli import CliLimits
from agenticsec.infrastructure.analyzers.workspace import WorkspaceLimits
from agenticsec.project_runs.jobs import AnalyzerJob, CheckKind, RuleBundleRef, WorkerPool
from agenticsec.project_runs.results import AnalyzerResult, FindingContext
from agenticsec.project_runs.semgrep_profile import SEMGREP_CE_VERSION, SEMGREP_RULES, SEMGREP_STEP
from agenticsec.project_runs.targets import SbomTarget, SourceTreeTarget, target_id
from tests.fakes import DATABASE_DSN
from tests.test_analyzer_workspace import FakeSnapshot

RULE = "python_deserialization_rule-pickle"
IDS = {"attempt_id": UUID(int=3), "result_id": UUID(int=4)}
PRIVATE = "private-test-marker-7103"
PATH = "src/tests/check.py"
RULE_FILES = (
    (
        "checks/rule-pickle.yml",
        RULE,
        b"""rules:
  - id: python_deserialization_rule-pickle
    metadata:
      shortDescription: Review deserialization
    message: |
      Check which data is deserialized.

      private-test-marker-7103
""",
    ),
    ("checks/other.yml", "another-rule", b"rules: [{id: mismatched, message: Wrong rule}]\n"),
)
BUNDLE_MANIFEST = json.dumps(
    {
        "bundle_id": SEMGREP_RULES.bundle_id,
        "version": SEMGREP_RULES.version,
        "semgrep_ce_version": SEMGREP_CE_VERSION,
        "rules": [
            {
                "path": path,
                "rule_id": rule_id,
                "languages": ["python"],
                "sha256": sha256(content).hexdigest(),
            }
            for path, rule_id, content in RULE_FILES
        ],
    }
).encode()
REF = SEMGREP_RULES.model_copy(update={"sha256": sha256(BUNDLE_MANIFEST).hexdigest()})

_FAKE = """
import hashlib, json, os, sys, time
from pathlib import Path
base = Path(__file__).parent
mode = (base / "mode").read_text()
if sys.argv[1:] == ["--version"]:
    print("fake-version-private-test-marker-7103" if mode == "version" else "1.187.0")
    sys.exit(0)
args = sys.argv[1:]
configs = [Path(args[i+1]) for i, arg in enumerate(args) if arg == "--config"]
(base / "invocation.tmp").write_text(json.dumps({
    "args": args,
    "configs": [hashlib.sha256(p.read_bytes()).hexdigest() for p in configs],
    "tree": sorted(str(p) for p in Path(".").rglob("*") if p.is_file()),
    "env": sorted(os.environ),
    "cwd": os.getcwd(),
    "pid": os.getpid(),
}))
(base / "invocation.tmp").replace(base / "invocation")
if mode == "wait":
    time.sleep(60)
if mode in {"stdout", "stderr"}:
    stream = sys.stdout if mode == "stdout" else sys.stderr
    stream.write("private-test-marker-7103" * 10000)
    sys.exit(0)
print("private-test-marker-7103", file=sys.stderr)
if mode == "invalid":
    print("private-test-marker-7103")
    sys.exit(2)
path = "src/tests/check.py"
paths = {"scanned": [path]}
errors = []
if mode == "coverage-gaps":
    skipped, failed = "src/minified.py", "src/syntax.py"
    paths["scanned"] += [skipped, failed]
    paths["skipped"] = [{"path": skipped, "reason": "minified"}]
    errors = [{"path": failed, "type": "Syntax error", "level": "warn", "code": 3}]
check_id = "another-rule" if mode == "without-description" else "python_deserialization_rule-pickle"
print(json.dumps({
    "version":"1.187.0", "engine_requested":"OSS",
    "results":[{"path":path,"start":{"line":2},"end":{"line":2},
                "check_id":check_id,
                "extra":{"severity":"WARNING",
                         "message":"private-test-marker-7103-message",
                         "lines":"private-test-marker-7103-lines",
                         "metavars":{"$VALUE":{"abstract_content":"private-test-marker-7103-var"}}}}],
    "paths":paths,"errors":errors,"skipped_rules":[]
}))
"""


def write_test_bundle(bundle: Path) -> None:
    (bundle / "checks").mkdir(parents=True)
    (bundle / "bundle.json").write_bytes(BUNDLE_MANIFEST)
    for path, _, content in RULE_FILES:
        (bundle / path).write_bytes(content)


@pytest.fixture
def config(tmp_path):
    cli = tmp_path / "fake-semgrep"
    cli.write_text(f"#!{sys.executable}\n" + _FAKE)
    cli.chmod(0o700)
    (tmp_path / "mode").write_text("ok")
    stage = tmp_path / "stage"
    stage.mkdir()
    bundle = tmp_path / "bundle"
    write_test_bundle(bundle)
    return dict(
        cli_path=cli,
        staging_root=stage,
        bundle_root=bundle,
        expected_rules=REF,
        cli_limits=CliLimits(stop_grace_seconds=0.01),
        workspace_limits=WorkspaceLimits(),
    )


@pytest.fixture
def snapshot():
    return FakeSnapshot(
        {
            PATH: b"import pickle\nvalue = pickle.loads(data)  # nosemgrep\n",
            "src/.semgrepignore": b"tests/\n",
            "src/.gitignore": b"tests/\n",
            "outside.py": b"pass",
            "src/README.md": b"notes",
        }
    )


def job(snapshot, rules: RuleBundleRef = REF):
    target = SourceTreeTarget(root="src")
    return AnalyzerJob(
        project_id=snapshot.manifest.project_id,
        snapshot_id=snapshot.manifest.snapshot_id,
        run_id=UUID(int=1),
        execution_id=UUID(int=2),
        profile_id="private-profile",
        profile_version=1,
        step_key="private-step",
        analyzer_key="semgrep.ce.1.187.0",
        check_kind=CheckKind.sast,
        worker_pool=WorkerPool.code,
        timeout_seconds=10,
        target=target,
        target_id=target_id(target),
        rules=rules,
    )


async def test_verified_local_rules_and_only_selected_sources_reach_cli(
    config, snapshot, tmp_path, monkeypatch
):
    monkeypatch.setenv("PRIVATE_SCANNER_TOKEN", PRIVATE)
    source = config["bundle_root"]
    (source / "checks" / "unlisted.yaml").write_text(PRIVATE)
    request = job(snapshot)
    async with open_semgrep_analyzer(**config) as analyzer:
        (source / "checks/rule-pickle.yml").write_text(PRIVATE)
        result = await analyzer.analyze(request, snapshot, **IDS)
    call = json.loads((tmp_path / "invocation").read_text())
    assert call["configs"] == [sha256(content).hexdigest() for _, _, content in RULE_FILES]
    assert call["tree"] == [PATH] and len(snapshot.reads) == 1
    assert not await asyncio.to_thread(Path(call["cwd"]).exists)
    assert "PRIVATE_SCANNER_TOKEN" not in call["env"]
    assert {
        "--oss-only",
        "--json",
        "--metrics=off",
        "--disable-version-check",
        "--disable-nosem",
        "--no-rewrite-rule-ids",
        "--no-git-ignore",
        "--x-ignore-semgrepignore-files",
    } <= set(call["args"])
    assert request.profile_id not in call["args"] and request.step_key not in call["args"]
    assert (
        result.outcome == "completed" and result.coverage.checked == result.coverage.expected == 1
    )
    assert result.attempt_id == IDS["attempt_id"] and result.result_id == IDS["result_id"]
    assert result.run_id == request.run_id and result.execution_id == request.execution_id
    assert result.snapshot_id == request.snapshot_id
    assert result.target == request.target and result.target_id == request.target_id
    assert result.analyzer_key == request.analyzer_key
    assert AnalyzerResult.model_validate(result.model_dump()) == result
    detail = result.coverage_detail
    assert detail is not None
    assert detail.languages["python"].checked == 1
    assert detail.policy_exclusions["outside_target"].sample_paths == ("outside.py",)
    (hit,) = result.findings
    assert (hit.rule_id, hit.location.path, hit.location.start_line, hit.severity) == (
        RULE,
        PATH,
        2,
        "medium",
    )
    assert hit.context == FindingContext(
        origin="rule_bundle",
        title="Review deserialization",
        description="Check which data is deserialized.",
    )
    engine, bundle = result.provenance
    assert (engine.kind, engine.version) == ("tool", "1.187.0")
    assert (bundle.kind, bundle.name, bundle.version, bundle.sha256) == (
        "rules",
        REF.bundle_id,
        REF.version,
        REF.sha256,
    )
    assert PRIVATE not in result.model_dump_json()
    assert not list(config["staging_root"].iterdir())


async def test_valid_hit_without_matching_rule_text_has_no_context(
    config, snapshot, tmp_path
) -> None:
    (tmp_path / "mode").write_text("without-description")
    async with open_semgrep_analyzer(**config) as analyzer:
        result = await analyzer.analyze(job(snapshot), snapshot, **IDS)

    assert result.outcome == "completed" and result.coverage.checked == 1
    (hit,) = result.findings
    assert hit.rule_id == "another-rule"
    assert hit.context is None and "context" not in hit.model_dump()
    assert PRIVATE not in result.model_dump_json()


async def test_catalog_opens_semgrep_with_pinned_default_bundle(config, snapshot, monkeypatch):
    monkeypatch.setenv("AGENTICSEC_SEMGREP__CLI_PATH", str(config["cli_path"]))
    monkeypatch.setenv("AGENTICSEC_SEMGREP__STAGING_ROOT", str(config["staging_root"]))
    monkeypatch.setenv("AGENTICSEC_SEMGREP__BUNDLE_ROOT", "")
    monkeypatch.setenv("AGENTICSEC_SEMGREP__CLI_LIMITS__MAX_STDOUT_BYTES", "2048")
    monkeypatch.setenv("AGENTICSEC_SEMGREP__WORKSPACE_LIMITS__MAX_FILES", "1")
    settings = Settings(database_dsn=DATABASE_DSN)
    runtime = settings.semgrep
    assert runtime is not None
    assert runtime.bundle_root is None
    assert runtime.cli_limits.max_stdout_bytes == 2048
    assert runtime.workspace_limits.max_files == 1

    catalog = build_analyzer_catalog(settings)
    key = SEMGREP_STEP.analyzer_key
    async with catalog.open_pool(WorkerPool.code, required_keys={key}) as adapters:
        result = await adapters[key].analyze(job(snapshot, SEMGREP_RULES), snapshot, **IDS)

    assert result.outcome == "completed"
    assert result.provenance[1].sha256 == SEMGREP_RULES.sha256
    assert not list(config["staging_root"].iterdir())


@pytest.mark.parametrize(
    ("damage", "reason"),
    [
        ("version", "semgrep_version_mismatch"),
        ("manifest", "semgrep_bundle_digest_mismatch"),
        ("yaml", "semgrep_rule_digest_mismatch"),
        ("identity", "semgrep_bundle_ref_mismatch"),
    ],
)
async def test_open_rejects_mismatched_pin_and_cleans_up(config, tmp_path, damage, reason):
    source = config["bundle_root"]
    if damage == "version":
        (tmp_path / "mode").write_text("version")
    elif damage == "manifest":
        with (source / "bundle.json").open("ab") as manifest:
            manifest.write(b" ")
    elif damage == "yaml":
        (source / "checks/rule-pickle.yml").write_text(PRIVATE)
    else:
        config["expected_rules"] = REF.model_copy(update={"version": PRIVATE})
    with pytest.raises(ValueError, match=f"^{reason}$"):
        async with open_semgrep_analyzer(**config):
            pytest.fail("adapter accepted invalid configuration")
    assert not list(config["staging_root"].iterdir())


async def test_open_requires_usable_staging_root(config):
    config["staging_root"] = config["cli_path"]
    with pytest.raises(NotADirectoryError):
        async with open_semgrep_analyzer(**config):
            pytest.fail("adapter accepted a file as its staging directory")


@pytest.mark.parametrize(
    "changes",
    [
        {"analyzer_key": PRIVATE},
        {"worker_pool": WorkerPool.secret},
        {"check_kind": CheckKind.secrets},
        {"rules": None},
        {"rules": REF.model_copy(update={"sha256": "a" * 64})},
        {"target": SbomTarget(blob_sha256="b" * 64, media_type="application/spdx+json")},
        {"project_id": PRIVATE},
        {"snapshot_id": "0" * 64},
    ],
)
async def test_job_mismatch_rejected_before_io(config, snapshot, tmp_path, changes):
    async with open_semgrep_analyzer(**config) as analyzer:
        with pytest.raises(
            ValueError, match=r"^(unsupported_semgrep_job|semgrep_snapshot_mismatch)$"
        ):
            await analyzer.analyze(job(snapshot).model_copy(update=changes), snapshot, **IDS)
    assert not snapshot.reads and not (tmp_path / "invocation").exists()


@pytest.mark.parametrize(
    ("mode", "reason"),
    [
        ("stdout", "cli_output_limit_exceeded"),
        ("stderr", "cli_output_limit_exceeded"),
        ("invalid", "invalid_semgrep_json"),
    ],
)
async def test_unusable_output_is_terminal_and_redacted(
    config, snapshot, tmp_path, caplog, mode, reason
):
    (tmp_path / "mode").write_text(mode)
    config["cli_limits"] = CliLimits(
        max_stdout_bytes=2048, max_stderr_bytes=2048, stop_grace_seconds=0.01
    )
    async with open_semgrep_analyzer(**config) as analyzer:
        result = await analyzer.analyze(job(snapshot), snapshot, **IDS)
    assert result.outcome == "failed" and result.reason_code == reason
    assert result.coverage.failed == 1 and not result.findings
    assert PRIVATE not in result.model_dump_json() + caplog.text
    assert not list(config["staging_root"].iterdir())


@pytest.mark.parametrize(
    ("files", "outcome", "reason"),
    [
        ({"src/info.md": b"note"}, "skipped", "no_matching_files"),
        ({"src/tool.rs": b"fn main() {}"}, "skipped", "no_rules"),
        ({PATH: b"big"}, "partial", "file_too_large"),
        ({PATH: b"x", "src/tool.rs": b"x"}, "partial", "incomplete_semgrep_coverage"),
    ],
)
async def test_scope_gaps_are_visible(config, tmp_path, files, outcome, reason):
    config["workspace_limits"] = WorkspaceLimits(max_file_bytes=1)
    snapshot = FakeSnapshot(files)
    async with open_semgrep_analyzer(**config) as analyzer:
        result = await analyzer.analyze(job(snapshot), snapshot, **IDS)
    assert (result.outcome, result.reason_code) == (outcome, reason)
    assert result.coverage.checked + result.coverage.skipped == result.coverage.expected
    detail = result.coverage_detail
    assert detail is not None and detail.matches(result.coverage)
    assert AnalyzerResult.model_validate_json(result.model_dump_json()) == result
    if reason == "incomplete_semgrep_coverage":
        assert detail.languages["rust"].reasons["no_rules"].sample_paths == ("src/tool.rs",)
    assert (tmp_path / "invocation").exists() == (reason == "incomplete_semgrep_coverage")


async def test_scanned_paths_with_skips_or_diagnostics_are_excluded_from_checked(config, tmp_path):
    (tmp_path / "mode").write_text("coverage-gaps")
    snapshot = FakeSnapshot(
        {
            PATH: b"pass",
            "src/minified.py": b"pass",
            "src/syntax.py": b"pass",
            "src/missing.py": b"pass",
        }
    )
    async with open_semgrep_analyzer(**config) as analyzer:
        result = await analyzer.analyze(job(snapshot), snapshot, **IDS)

    assert result.outcome == "partial"
    assert result.coverage.expected == 4
    assert (result.coverage.checked, result.coverage.skipped, result.coverage.failed) == (1, 2, 1)
    assert result.coverage_detail is not None
    row = result.coverage_detail.languages["python"]
    assert {code: reason.sample_paths for code, reason in row.reasons.items()} == {
        "minified": ("src/minified.py",),
        "parse_error": ("src/syntax.py",),
        "unknown_skip": ("src/missing.py",),
    }


async def test_job_deadline_includes_materialization(config, snapshot, tmp_path):
    entered = asyncio.Event()

    async def slow_read(ref):
        entered.set()
        await asyncio.Future()

    snapshot.read_blob = slow_read
    async with open_semgrep_analyzer(**config) as analyzer:
        with pytest.raises(TimeoutError):
            await analyzer.analyze(
                job(snapshot).model_copy(update={"timeout_seconds": 1}), snapshot, **IDS
            )
    assert entered.is_set() and not (tmp_path / "invocation").exists()
    assert not list(config["staging_root"].iterdir())


async def test_workspace_budget_rejects_job_before_reading_sources(config, snapshot, tmp_path):
    config["workspace_limits"] = WorkspaceLimits(max_total_bytes=1)
    async with open_semgrep_analyzer(**config) as analyzer:
        result = await analyzer.analyze(job(snapshot), snapshot, **IDS)
    assert (result.outcome, result.reason_code) == ("failed", "workspace_too_large")
    assert not snapshot.reads and not (tmp_path / "invocation").exists()


async def test_corrupt_blob_fails_before_cli_and_removes_private_files(config, snapshot, tmp_path):
    snapshot.read_blob = AsyncMock(return_value=PRIVATE.encode())
    async with open_semgrep_analyzer(**config) as analyzer:
        result = await analyzer.analyze(job(snapshot), snapshot, **IDS)
    assert (result.outcome, result.reason_code) == ("failed", "snapshot_integrity_error")
    assert result.coverage.expected == result.coverage.failed == 1
    assert PRIVATE not in result.model_dump_json()
    assert not list(config["staging_root"].iterdir()) and not (tmp_path / "invocation").exists()


async def test_cli_timeout_reaches_worker_retry_policy(config, snapshot, tmp_path):
    (tmp_path / "mode").write_text("wait")
    config["cli_limits"] = CliLimits(timeout_seconds=0.6, stop_grace_seconds=0.01)
    async with open_semgrep_analyzer(**config) as analyzer:
        with pytest.raises(TimeoutError):
            await analyzer.analyze(job(snapshot), snapshot, **IDS)
    assert not list(config["staging_root"].iterdir())


async def test_transient_snapshot_failure_redacted(config, snapshot):
    snapshot.read_blob = AsyncMock(side_effect=OSError(PRIVATE))
    async with open_semgrep_analyzer(**config) as analyzer:
        with pytest.raises(TransientAnalysisError, match=r"^semgrep_unavailable$"):
            await analyzer.analyze(job(snapshot), snapshot, **IDS)
    assert not list(config["staging_root"].iterdir())


async def test_cancellation_reaps_cli_and_removes_attempt_workspace(config, snapshot, tmp_path):
    (tmp_path / "mode").write_text("wait")
    async with open_semgrep_analyzer(**config) as analyzer:
        before = set(config["staging_root"].iterdir())
        pending = asyncio.create_task(analyzer.analyze(job(snapshot), snapshot, **IDS))
        async with asyncio.timeout(5):
            while not (tmp_path / "invocation").exists():  # noqa: ASYNC110 - child process signal
                await asyncio.sleep(0.01)
            pending.cancel()
            with pytest.raises(asyncio.CancelledError):
                await pending
        assert set(config["staging_root"].iterdir()) == before
        pid = json.loads((tmp_path / "invocation").read_text())["pid"]
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
    assert not list(config["staging_root"].iterdir())


async def test_pinned_cli_reports_ignored_test_source_with_nosemgrep(config, snapshot):
    cli = os.getenv("SEMGREP_TEST_CLI")
    if not cli:
        pytest.skip("set SEMGREP_TEST_CLI to the pinned CE executable")
    config["cli_path"] = Path(cli)
    config["bundle_root"] = None
    config["expected_rules"] = SEMGREP_RULES
    async with open_semgrep_analyzer(**config) as analyzer:
        result = await analyzer.analyze(job(snapshot, SEMGREP_RULES), snapshot, **IDS)
    assert result.outcome == "completed"
    assert result.coverage.expected == result.coverage.checked == 1
    assert [(f.rule_id, f.location.path, f.location.start_line) for f in result.findings] == [
        (RULE, PATH, 2)
    ]
