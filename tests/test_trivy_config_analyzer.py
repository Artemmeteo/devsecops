import asyncio
import json
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4, uuid5

import pytest
from config_analyzer.models import ConfigScanLimits
from config_analyzer.ports import ConfigCliLimits
from config_analyzer.trivy import TrivyConfigScanner, TrivyConfigSettings

from agenticsec.application.ports.project_scan import Analyzer, TransientAnalysisError
from agenticsec.bootstrap import trivy_worker
from agenticsec.bootstrap.analyzer_catalog import AnalyzerCatalogError, build_analyzer_catalog
from agenticsec.config import Settings
from agenticsec.infrastructure.analyzers import trivy_config
from agenticsec.infrastructure.analyzers.cli import CliOutputLimitError, CliResult, CliTimeoutError
from agenticsec.infrastructure.analyzers.trivy_config import (
    TrivyCliRunner,
    TrivyConfigAnalyzer,
    TrivyRelease,
)
from agenticsec.project_inputs.models import BlobRef, Manifest, SourceFileRef
from agenticsec.project_inputs.store import SnapshotIntegrityError
from agenticsec.project_runs.jobs import AnalyzerJob, CheckKind, RuleBundleRef, WorkerPool
from agenticsec.project_runs.results import (
    AnalyzerResult,
    FileLocation,
    FindingContext,
    matches_job,
)
from agenticsec.project_runs.targets import SbomTarget, SourceTreeTarget, target_id
from agenticsec.project_runs.trivy_profile import TRIVY_CONFIG_KEY
from tests.fakes import DATABASE_DSN

FIXTURES = Path(__file__).resolve().parents[1] / "services/config-analyzer/tests/fixtures/trivy"
SANDBOX = Path("/opt/agenticsec/bin/trivy-offline")


class FakeSnapshot:
    def __init__(self, files: dict[str, bytes]):
        self.blobs = {sha256(data).hexdigest(): data for data in files.values()}
        self.manifest = Manifest(
            project_id="demo",
            files=tuple(
                SourceFileRef(
                    path=path, blob=BlobRef(sha256=sha256(data).hexdigest(), size=len(data))
                )
                for path, data in files.items()
            ),
        )
        self.reads: list[BlobRef] = []

    async def read_blob(self, ref: BlobRef) -> bytes:
        self.reads.append(ref)
        return self.blobs[ref.sha256]


def _job(snapshot: FakeSnapshot, **overrides) -> AnalyzerJob:
    target = overrides.get("target", SourceTreeTarget(root="app"))
    return AnalyzerJob(
        **{
            "project_id": snapshot.manifest.project_id,
            "run_id": uuid4(),
            "execution_id": uuid4(),
            "snapshot_id": snapshot.manifest.snapshot_id,
            "profile_id": "test-profile",
            "profile_version": 1,
            "step_key": "config",
            "analyzer_key": TRIVY_CONFIG_KEY,
            "check_kind": CheckKind.misconfiguration,
            "worker_pool": WorkerPool.config,
            "target_id": target_id(target),
            "target": target,
            "timeout_seconds": 30,
            **overrides,
        }
    )


def _docker_report(case: str = "bad") -> bytes:
    document = json.loads((FIXTURES / "expected" / f"{case}.json").read_bytes())
    document["Results"][0]["Target"] = "app/Dockerfile"
    return json.dumps(document).encode()


@pytest.fixture
def snapshot():
    return FakeSnapshot(
        {
            "app/Dockerfile": (FIXTURES / "inputs/bad/Dockerfile").read_bytes(),
            "app/trivy.txt": b"private",
            "app2/Dockerfile": b"FROM scratch",
        }
    )


@pytest.fixture
def setup(tmp_path, monkeypatch):
    staging = tmp_path / "staging"
    staging.mkdir()
    binary = tmp_path / "trivy"
    binary.write_bytes(b"synthetic executable")
    release = TrivyRelease(binary_sha256=sha256(binary.read_bytes()).hexdigest())
    cli = AsyncMock(return_value=CliResult(0, _docker_report(), b""))
    monkeypatch.setattr(trivy_config, "run_cli", cli)
    scanner = TrivyConfigScanner(
        TrivyCliRunner(release, sandbox_executable=SANDBOX),
        TrivyConfigSettings(
            executable=binary,
            limits=ConfigCliLimits(
                timeout_seconds=12, max_stdout_bytes=50_000, max_stderr_bytes=4096
            ),
        ),
    )
    analyzer: Analyzer = TrivyConfigAnalyzer(
        scanner, staging_root=staging, limits=ConfigScanLimits(), release=release
    )
    return analyzer, staging, binary, release, cli


async def test_analyzer_runs_with_selected_targets_and_maps_findings(snapshot, setup):
    analyzer, staging, binary, release, cli = setup
    job, attempt_id, result_id = _job(snapshot), uuid4(), uuid4()

    async def run(argv, *, cwd, env, limits):
        assert cwd.parent == staging
        assert {p.relative_to(cwd).as_posix() for p in cwd.rglob("*") if p.is_file()} == {
            "app/Dockerfile"
        }
        assert cwd.joinpath("app/Dockerfile").read_bytes().startswith(b"FROM alpine")
        assert argv[0] == str(SANDBOX)
        assert argv[1:4] == (str(Path(env["HOME"]).parent), str(binary), "config")
        assert set(env) == {"HOME", "TMPDIR"}
        assert limits.timeout_seconds == 12
        assert limits.max_stdout_bytes == 50_000 and limits.max_stderr_bytes == 4096
        return CliResult(0, _docker_report(), b"")

    cli.side_effect = run
    result = await analyzer.analyze(job, snapshot, attempt_id=attempt_id, result_id=result_id)
    assert matches_job(result, job, attempt_id, result_id)
    assert AnalyzerResult.model_validate_json(result.model_dump_json()) == result
    assert result.outcome == "partial"
    assert result.reason_code == "inline_suppressions_unobservable"
    assert result.coverage.expected == result.coverage.checked == 1
    assert result.coverage.reason_codes == ()
    assert result.coverage.limitations == ("inline_suppressions_unobservable",)
    assert not result.coverage.is_complete
    (finding,) = result.findings
    assert (finding.rule_id, finding.severity) == ("DS-0002", "high")
    assert finding.location == FileLocation(path="app/Dockerfile", start_line=2, end_line=2)
    assert finding.finding_id == uuid5(result_id, "0")
    assert finding.context is not None
    assert finding.context.origin == "scanner_rule"
    assert finding.context.title == "Image user should not be 'root'"
    assert finding.context.description
    assert finding.context.remediation == "Add 'USER <non root user name>' line to the Dockerfile"
    assert [(p.kind, p.version, p.sha256) for p in result.provenance] == [
        ("tool", "0.77.0", release.binary_sha256),
        ("rules", "0.77.0", None),
    ]
    assert len(snapshot.reads) == 1
    assert not list(staging.iterdir())


async def test_kubernetes_descriptions_preserve_both_finding_locations(setup) -> None:
    analyzer, _, _, _, cli = setup
    path = "app/pods.yaml"
    snapshot = FakeSnapshot({path: (FIXTURES / "inputs/multi/pods.yaml").read_bytes()})
    document = json.loads((FIXTURES / "expected/multi.json").read_bytes())
    (row,) = document["Results"]
    row["Target"] = path
    cli.return_value = CliResult(0, json.dumps(document).encode(), b"")
    result_id = uuid4()
    result = await analyzer.analyze(
        _job(snapshot), snapshot, attempt_id=uuid4(), result_id=result_id
    )

    assert (result.outcome, result.reason_code) == ("partial", "inline_suppressions_unobservable")
    assert result.coverage.checked == result.coverage.expected == 1
    assert [finding.rule_id for finding in result.findings] == [
        check["ID"] for check in row["Misconfigurations"]
    ]
    assert [finding.finding_id for finding in result.findings] == [
        uuid5(result_id, str(index)) for index in range(len(row["Misconfigurations"]))
    ]
    for rule_id in ("KSV-0014", "KSV-0017"):
        findings = [finding for finding in result.findings if finding.rule_id == rule_id]
        assert [finding.location for finding in findings] == [
            FileLocation(path=path, start_line=7, end_line=10),
            FileLocation(path=path, start_line=18, end_line=21),
        ]
        assert [finding.context for finding in findings] == [
            FindingContext(
                origin="scanner_rule",
                title=check["Title"],
                description=check["Description"],
                remediation=check["Resolution"],
            )
            for check in row["Misconfigurations"]
            if check["ID"] == rule_id
        ]


async def test_invalid_rule_fields_and_private_cli_text_do_not_leak(snapshot, setup) -> None:
    analyzer, _, _, _, cli = setup
    document = json.loads(_docker_report())
    (check,) = document["Results"][0]["Misconfigurations"]
    check.update(Title=" ", Description="private-description\x00", Resolution=42)
    check["Message"] = "private-message"
    check["CauseMetadata"].update(
        Code={"Lines": [{"Content": "private-code"}]}, Resource="private-resource"
    )
    cli.return_value = CliResult(
        0, json.dumps(document).encode(), b"fixture\tWARN\tprivate-stderr\n"
    )
    result = await analyzer.analyze(_job(snapshot), snapshot, attempt_id=uuid4(), result_id=uuid4())

    assert (result.outcome, result.reason_code) == ("partial", "inline_suppressions_unobservable")
    assert result.coverage.checked == result.coverage.expected == 1
    (finding,) = result.findings
    assert finding.rule_id == "DS-0002"
    assert finding.location == FileLocation(path="app/Dockerfile", start_line=2, end_line=2)
    assert finding.context is None
    assert "context" not in finding.model_dump()
    assert "private-" not in result.model_dump_json()


async def test_clean_dockerfile_reports_full_counts_with_inline_suppression_limitation(setup):
    analyzer, _, _, _, cli = setup
    snapshot = FakeSnapshot({"app/Dockerfile": (FIXTURES / "inputs/clean/Dockerfile").read_bytes()})
    cli.return_value = CliResult(0, _docker_report("clean"), b"")
    result = await analyzer.analyze(_job(snapshot), snapshot, attempt_id=uuid4(), result_id=uuid4())

    assert (result.outcome, result.reason_code) == ("partial", "inline_suppressions_unobservable")
    assert result.coverage.expected == result.coverage.checked == 1
    assert result.coverage.skipped == result.coverage.failed == 0
    assert result.coverage.reason_codes == ()
    assert result.coverage.limitations == ("inline_suppressions_unobservable",)
    assert not result.findings


@pytest.mark.parametrize("filename", ["app/README.md", "app/settings.yml", "app2/Dockerfile"])
async def test_no_applicable_target_skips_without_cli(setup, filename):
    analyzer, staging, _, _, cli = setup
    snapshot = FakeSnapshot({filename: b"name: example"})
    result = await analyzer.analyze(_job(snapshot), snapshot, attempt_id=uuid4(), result_id=uuid4())
    assert result.outcome == "skipped" and result.reason_code == "no_targets"
    assert result.coverage.expected == result.coverage.checked == 0
    assert len(snapshot.reads) == int(filename.endswith(".yml"))
    cli.assert_not_awaited()
    assert not list(staging.iterdir())


async def test_terraform_context_is_materialized_but_does_not_inflate_coverage(setup):
    analyzer, staging, _, _, cli = setup
    paths = {
        "app/main.tf": b'module "store" { source = "./modules/store" }',
        "app/modules/store/main.tf": b'resource "aws_s3_bucket" "example" {}',
        "app/policy.tftpl": b"{}",
        "app/env.tfvars": b'label = "test"',
    }
    snapshot = FakeSnapshot(paths)

    async def run(argv, *, cwd, env, limits):
        assert {
            p.relative_to(cwd).as_posix() for p in cwd.rglob("*") if p.is_file()
        } == paths.keys()
        document = json.loads((FIXTURES / "expected/local.json").read_bytes())
        document["Results"][1]["Target"] = "app/modules/store/main.tf"
        for item in document["Results"][1]["Misconfigurations"]:
            item["CauseMetadata"].update(StartLine=1, EndLine=1)
        return CliResult(0, json.dumps(document).encode(), b"")

    cli.side_effect = run
    result = await analyzer.analyze(_job(snapshot), snapshot, attempt_id=uuid4(), result_id=uuid4())
    assert result.outcome == "partial"
    assert result.coverage.expected == 2
    assert result.coverage.checked == result.coverage.failed == 1
    assert set(result.coverage.reason_codes) == {
        "unmapped_target",
        "unconfirmed_file",
    }
    assert result.reason_code == result.coverage.reason_codes[0]
    assert result.coverage.limitations == ("inline_suppressions_unobservable",)
    assert {f.location.path for f in result.findings} == {"app/modules/store/main.tf"}
    assert not list(staging.iterdir())


@pytest.mark.parametrize(
    ("updates", "error"),
    [
        ({"worker_pool": WorkerPool.code}, "unsupported_trivy_config_job"),
        ({"analyzer_key": "foundation.config"}, "unsupported_trivy_config_job"),
        ({"check_kind": CheckKind.sast}, "unsupported_trivy_config_job"),
        (
            {"target": SbomTarget(blob_sha256="a" * 64, media_type="application/spdx+json")},
            "unsupported_trivy_config_job",
        ),
        (
            {"rules": RuleBundleRef(bundle_id="custom", version="1", sha256="a" * 64)},
            "unsupported_trivy_config_job",
        ),
        ({"project_id": "other"}, "trivy_snapshot_mismatch"),
        ({"snapshot_id": "f" * 64}, "trivy_snapshot_mismatch"),
    ],
)
async def test_job_mismatch_rejected_before_io(snapshot, setup, updates, error):
    analyzer, staging, _, _, cli = setup
    with pytest.raises(ValueError, match=error):
        await analyzer.analyze(
            _job(snapshot, **updates), snapshot, attempt_id=uuid4(), result_id=uuid4()
        )
    cli.assert_not_awaited()
    assert not snapshot.reads and not list(staging.iterdir())


@pytest.mark.parametrize("error", [SnapshotIntegrityError("private"), OSError("private")])
async def test_blob_read_failure_cleans_up_and_never_invokes_cli(setup, monkeypatch, error):
    analyzer, staging, _, _, cli = setup
    snapshot = FakeSnapshot({"app/Dockerfile": b"FROM alpine", "app/main.tf": b"locals {}"})
    blob_reader = AsyncMock(side_effect=[b"FROM alpine", error])
    monkeypatch.setattr(snapshot, "read_blob", blob_reader)

    async def analyze():
        return await analyzer.analyze(
            _job(snapshot), snapshot, attempt_id=uuid4(), result_id=uuid4()
        )

    if isinstance(error, OSError):
        with pytest.raises(TransientAnalysisError, match=r"^trivy_workspace_unavailable$"):
            await analyze()
    else:
        result = await analyze()
        assert result.outcome == "failed"
        assert result.reason_code == "snapshot_integrity_error"
        assert "private" not in result.model_dump_json()
    assert blob_reader.await_count == 2
    cli.assert_not_awaited()
    assert not list(staging.iterdir())


async def test_blob_with_wrong_digest_is_rejected_before_cli(setup):
    analyzer, staging, _, _, cli = setup
    snapshot = FakeSnapshot({"app/Dockerfile": b"FROM alpine"})
    ref = snapshot.manifest.files[0].blob
    snapshot.blobs[ref.sha256] = b"FROM debian"

    result = await analyzer.analyze(_job(snapshot), snapshot, attempt_id=uuid4(), result_id=uuid4())

    assert (result.outcome, result.reason_code) == ("failed", "snapshot_integrity_error")
    cli.assert_not_awaited()
    assert not list(staging.iterdir())


@pytest.mark.parametrize(
    ("error", "kind", "message"),
    [
        (CliTimeoutError("private"), TimeoutError, r"^cli_timeout$"),
        (OSError("private"), TransientAnalysisError, r"^cli_unavailable$"),
    ],
)
async def test_retryable_cli_failures_use_worker_policy(snapshot, setup, error, kind, message):
    analyzer, staging, _, _, cli = setup
    cli.side_effect = error
    with pytest.raises(kind, match=message):
        await analyzer.analyze(_job(snapshot), snapshot, attempt_id=uuid4(), result_id=uuid4())
    assert not list(staging.iterdir())


async def test_cli_output_limit_returns_terminal_failure(snapshot, setup):
    analyzer, staging, _, _, cli = setup
    cli.side_effect = CliOutputLimitError("private")
    result = await analyzer.analyze(_job(snapshot), snapshot, attempt_id=uuid4(), result_id=uuid4())
    assert result.outcome == "failed" and result.reason_code == "cli_output_limit"
    assert result.coverage.failed == 1 and not result.findings
    assert "private" not in result.model_dump_json()
    assert not list(staging.iterdir())


async def test_binary_digest_mismatch_prevents_launch(snapshot, setup):
    analyzer, staging, binary, _, cli = setup
    binary.write_bytes(b"changed")
    with pytest.raises(ValueError, match="trivy_binary_digest_mismatch"):
        await analyzer.analyze(_job(snapshot), snapshot, attempt_id=uuid4(), result_id=uuid4())
    cli.assert_not_awaited()
    assert not list(staging.iterdir())


@pytest.mark.parametrize(
    ("probe_version", "failure"),
    [
        ("0.77.0", None),
        ("0.76.0", "trivy_binary_version_mismatch"),
        (None, "trivy_startup_cli_timeout"),
    ],
)
async def test_catalog_probes_trivy_before_opening_config_pool(
    setup, tmp_path, monkeypatch, probe_version, failure
):
    _, staging, binary, _, cli = setup
    binary.chmod(0o700)
    launcher = tmp_path / "trivy-offline"
    launcher.touch(mode=0o700)
    monkeypatch.setattr(
        trivy_worker, "platform", SimpleNamespace(system=lambda: "Linux", machine=lambda: "arm64")
    )
    release = json.loads((FIXTURES.parents[2] / "trivy-release.json").read_bytes())
    digest = release["linux"]["arm64"]["binary_sha256"]

    def binary_digest(path):
        assert path == binary
        return digest

    monkeypatch.setattr(trivy_config, "_binary_sha256", binary_digest)
    settings = Settings(
        database_dsn=DATABASE_DSN,
        trivy_config={
            "executable": binary,
            "staging_root": staging,
            "sandbox_executable": launcher,
        },
        project_pipeline={"startup_timeout_seconds": 2},
    )
    if probe_version is None:
        cli.side_effect = CliTimeoutError("private")
    else:
        cli.return_value = CliResult(0, json.dumps({"Version": probe_version}).encode(), b"")
    catalog = build_analyzer_catalog(settings)
    pool = catalog.open_pool(WorkerPool.config, required_keys={TRIVY_CONFIG_KEY})

    if failure:
        with pytest.raises(AnalyzerCatalogError, match=f"^{failure}$"):
            async with pool:
                pytest.fail("opened a pool with an invalid Trivy runtime")
    else:
        async with pool as adapters:
            assert adapters.keys() == {"foundation.config", TRIVY_CONFIG_KEY}
    assert cli.await_args.args[0][2:] == (
        str(binary),
        "--config",
        "",
        "--version",
        "--format",
        "json",
    )
    assert cli.await_args.kwargs["limits"].timeout_seconds == 2
    assert not list(staging.iterdir())


async def test_cancellation_reaches_cli_before_both_workspaces_are_removed(snapshot, setup):
    analyzer, staging, _, _, cli = setup
    started, stopped = asyncio.Event(), asyncio.Event()
    workspaces: list[Path] = []

    async def run(argv, *, cwd, env, limits):
        scratch = Path(env["HOME"]).parent
        workspaces.extend([cwd, scratch])
        started.set()
        try:
            await asyncio.Future()
        finally:
            assert cwd.is_dir() and scratch.is_dir()
            stopped.set()

    cli.side_effect = run
    task = asyncio.create_task(
        analyzer.analyze(_job(snapshot), snapshot, attempt_id=uuid4(), result_id=uuid4())
    )
    try:
        await asyncio.wait_for(started.wait(), timeout=5)
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert stopped.is_set()
    assert workspaces and all(not path.exists() for path in workspaces)
    assert not list(staging.iterdir())
