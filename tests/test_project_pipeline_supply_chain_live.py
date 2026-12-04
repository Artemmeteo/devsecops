"""Real, opt-in upload, dispatch, scan and report on a private TLS registry."""

import base64
import json
import os
import re
import shutil
import tarfile
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from uuid import uuid4

import pytest
from supply_chain_analyzer.runtime_files import releases
from supply_chain_analyzer.sbom import CYCLONEDX, SPDX

from agenticsec.api.project_schemas import CreateRunRequest, SnapshotReceipt
from agenticsec.project_runs.jobs import WorkerPool
from agenticsec.project_runs.targets import target_id
from tests.test_project_pipeline_live import (
    PROJECT,
    ROOT,
    Compose,
    Pipeline,
    _docker,
    republish,
    until,
)
from tests.test_project_pipeline_live import pipeline as pipeline

pytestmark = pytest.mark.skipif(
    os.environ.get("PROJECT_SCAN_TEST_SUPPLY_CHAIN_DOCKER") != "1",
    reason="enable PROJECT_SCAN_TEST_SUPPLY_CHAIN_DOCKER for the pinned TLS registry stack",
)
FIXTURES = ROOT / "services/supply-chain-analyzer/tests/fixtures"
LIVE = ROOT / "tests/fixtures/supply_chain_live"
REGISTRY = "registry.supply-chain.test:5000"
PINS = {
    "index": "sha256:fc1eeb86ff9f497f0e030e25c759fb4cb627e55a376db0054daaa306ae684f57",
    "arm64": "sha256:f0fc32f394e2f13b01b87b4b795487964c175080b4024bc2d57ab685935589d6",
    "docker": "sha256:d13bd994b0a964f264ac8b8d201823f554b39c5890e97152872743489aaac23c",
}
DB_PIN = "e34ca61332e01c5672bb21c40efbd6881ecd30b7598e319db296e17a381bc01e"
SOURCE = b"private-source-live12"
AUTH = base64.b64encode(b"fixture:synthetic-auth-live12")
FORBIDDEN = (
    SOURCE,
    AUTH,
    b"synthetic-auth-live12",
    b"raw-inventory-live12",
    b'"SchemaVersion"',
    b'"ArtifactName"',
    b'"matches"',
    b'"source":{"type"',
)


def check_private(data):
    if any(marker in data for marker in FORBIDDEN):
        pytest.fail("private scanner data appeared in public output", pytrace=False)


@pytest.fixture(scope="module")
def stack():
    docker = shutil.which("docker")
    assert docker, "Docker Compose required"
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(
            ("AGENTICSEC_", "COMPOSE_", "POSTGRES_", "PROJECT_SCAN_", "PROJECT_SUPPLY_CHAIN_")
        )
    }
    for key in ("SUPPLY_TEST_RELEASE", "PROJECT_SUPPLY_CHAIN_TLS_DIR"):
        if not os.environ.get(key):
            pytest.fail(f"{key} must point to a dedicated test fixture", pytrace=False)
        try:
            path = Path(os.environ[key]).resolve(strict=True)
        except OSError:
            pytest.fail(f"{key} fixture is unavailable", pytrace=False)
        if not path.is_dir():
            pytest.fail(f"{key} must point to a directory", pytrace=False)
        env[key] = str(path)
    for role in ("API", "DEPENDENCIES", "IMAGE"):
        key = f"SUPPLY_TEST_{role}"
        image = env.get(key, "")
        if not re.fullmatch(r"[a-z0-9./:_-]+@sha256:[a-f0-9]{64}", image):
            pytest.fail(f"{key} requires a local image pinned by digest", pytrace=False)
        digests = json.loads(
            _docker(docker, "image", "inspect", "--format", "{{json .RepoDigests}}", image)
        )
        if image not in (digests or ()):
            pytest.fail(f"Local digest mismatch for {key}", pytrace=False)
    launcher = env.get("SUPPLY_TEST_LAUNCHER_SHA256", "")
    if not re.fullmatch(r"[a-f0-9]{64}", launcher):
        pytest.fail("SUPPLY_TEST_LAUNCHER_SHA256 is required", pytrace=False)
    pin = env.get("SUPPLY_TEST_DB_SHA256", DB_PIN)
    try:
        manifest = (Path(env["SUPPLY_TEST_RELEASE"]) / "bundle.json").read_bytes()
    except OSError:
        pytest.fail("Supply Chain database manifest is unavailable", pytrace=False)
    if sha256(manifest).hexdigest() != pin:
        pytest.fail("Supply Chain database manifest digest mismatch", pytrace=False)
    owner = uuid4().hex
    env.update(
        POSTGRES_PASSWORD=uuid4().hex,
        PROJECT_SUPPLY_CHAIN_LAUNCHER_SHA256=launcher,
        PROJECT_SUPPLY_CHAIN_DEPENDENCIES_DB_SHA256=pin,
        PROJECT_SUPPLY_CHAIN_IMAGE_DB_SHA256=pin,
        AGENTICSEC_ENABLED_PROJECT_PROFILES='[{"profile_id":"supply-chain-pilot","profile_version":1}]',
        AGENTICSEC_PROJECT_PIPELINE__DEPENDENCIES_CAPACITY="8",
        AGENTICSEC_PROJECT_PIPELINE__IMAGE_CAPACITY="4",
        AGENTICSEC_PROJECT_PIPELINE__STARTUP_TIMEOUT_SECONDS="180",
        AGENTICSEC_PROJECT_RABBITMQ_QUEUE_TTL_MS="300000",
        AGENTICSEC_SNAPSHOT_UPLOAD_GRANTS=json.dumps(
            [{"project_id": PROJECT, "token_sha256": sha256(owner.encode()).hexdigest()}]
        ),
        PROJECT_SUPPLY_CHAIN_REGISTRY_GRANTS=json.dumps(
            [{"project_id": PROJECT, "registry": REGISTRY, "repository_prefix": "test"}]
        ),
    )
    compose = Compose(
        docker,
        f"supply-live-{uuid4().hex}",
        LIVE / "compose.yml",
        env,
        (ROOT / "compose.project-scan-supply-chain.yml",),
    )
    env["SUPPLY_TEST_AUTH"] = json.dumps({"auths": {REGISTRY: {"auth": AUTH.decode()}}})
    try:
        compose.run("config", "--quiet")
        compose.run("run", "--rm", "--no-deps", "release-init", deadline=300)
        compose.run(
            "run",
            "--rm",
            "--no-deps",
            "auth-init",
            "python",
            "-c",
            "import os; p='/auth/auth.json'; os.umask(0o077); "
            "open(p,'x').write(os.environ['SUPPLY_TEST_AUTH']); os.chown(p,10001,10001)",
        )
        compose.run("up", "--wait", "--no-build", "supply-chain-registry")
        assert json.loads(compose.run("run", "--no-deps", "--rm", "registry-seed")) == PINS
        compose.run(
            "up",
            "--wait",
            "--no-build",
            "--wait-timeout",
            "220",
            "app",
            "project-sender",
            "project-dlq",
            "project-worker-dependencies",
            "project-worker-image",
            deadline=300,
        )
        compose.wait_for_consumers((WorkerPool.dependencies, WorkerPool.image), timeout=200)
        yield compose, owner, ""
    finally:
        try:
            check_private(compose.run("logs", "--no-color").encode())
        finally:
            compose.run("down", "--volumes", "--remove-orphans", deadline=150)


async def private_response(response):
    check_private(await response.aread())


async def scan(pipe: Pipeline, files, *, sboms=(), image=None):
    if private_response not in pipe.api.event_hooks["response"]:
        pipe.api.event_hooks["response"].append(private_response)
    archive = BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz", format=tarfile.USTAR_FORMAT) as tar:
        for path, data in {"source.txt": SOURCE, **files}.items():
            info = tarfile.TarInfo(path)
            info.size = len(data)
            tar.addfile(info, BytesIO(data))
    blob = archive.getvalue()
    revision = "a" * 40
    metadata = {
        "repository_id": PROJECT,
        "revision": revision,
        "archive_sha256": sha256(blob).hexdigest(),
        "sboms": [],
        "image": image,
    }
    parts = {}
    for name, media, data in sboms:
        metadata["sboms"].append(
            {
                "part_name": name,
                "media_type": media,
                "sha256": sha256(data).hexdigest(),
                "subject": {"kind": "revision", "revision": revision},
            }
        )
        parts[name] = (name, data, media)
    parts = {
        "archive": ("source.tar.gz", blob, "application/gzip"),
        "metadata": ("metadata.json", json.dumps(metadata), "application/json"),
        **parts,
    }
    upload = await pipe.api.post(f"/api/v1/projects/{PROJECT}/snapshots", files=parts)
    receipt = SnapshotReceipt.model_validate_json(upload.raise_for_status().content)
    request = CreateRunRequest(
        snapshot_id=receipt.snapshot_id,
        profile_id="supply-chain-pilot",
        profile_version=1,
        ci_run_id=uuid4().hex,
    )
    run = await pipe.submit(request)
    status = await until(
        lambda: pipe.status(run),
        lambda s: s.status == "finished",
        "supply-chain report",
        deadline_seconds=320,
    )
    report = await pipe.report(run)
    assert (report.run_id, report.snapshot_id, report.profile_id, report.profile_version) == (
        run,
        receipt.snapshot_id,
        request.profile_id,
        1,
    )
    assert {(e.execution_id, e.target_id, e.analyzer_key) for e in status.executions} == {
        (r.execution_id, target_id(r.target), r.analyzer_key) for r in report.results
    }
    assert len({r.target_id for r in report.results}) == len(report.results)
    for result in report.results:
        assert (result.run_id, result.snapshot_id) == (run, receipt.snapshot_id)
        row = await pipe.db.fetchrow(
            "SELECT e.final_attempt_id,a.result_id FROM analyzer_executions e "
            "JOIN analyzer_attempts a ON a.id=e.final_attempt_id WHERE e.id=$1",
            result.execution_id,
        )
        assert tuple(row) == (result.attempt_id, result.result_id)
    return request, report


def provenance(result, stack, tools, databases):
    release = json.loads((Path(stack.env["SUPPLY_TEST_RELEASE"]) / "bundle.json").read_bytes())
    dbs = {d["name"]: d for d in release["databases"]}
    components = {(c.kind, c.name): c for c in result.provenance}
    assert set(components) == {
        *(("database", db) for db in databases),
        *(("tool", tool) for tool in tools),
    }
    for db in databases:
        component = components["database", db]
        assert component.sha256 == dbs[db]["database_sha256"]
        assert component.version == dbs[db]["built_at"].replace("Z", "+00:00")
    service = (
        "project-worker-image"
        if result.analyzer_key == "trivy-image"
        else "project-worker-dependencies"
    )
    machine = stack.run("exec", "-T", service, "uname", "-m")
    worker_platform = {"aarch64": "linux/arm64", "x86_64": "linux/amd64"}[machine]
    for tool in tools:
        component = components["tool", tool]
        pin = releases()[tool]
        assert component.version == pin.version
        assert component.sha256 == pin.artifacts[worker_platform].binary_sha256


def clean_lock():
    raw = json.loads((FIXTURES / "lockfiles/inputs/nested/package-lock.json").read_bytes())
    raw["packages"] = {
        "": {"dependencies": {"fixture-clean-live12": "1.0.0"}},
        "node_modules/fixture-clean-live12": {"version": "1.0.0"},
    }
    return {"package-lock.json": json.dumps(raw).encode()}


async def test_mixed_lockfiles_and_missing_targets(pipeline):
    inputs = FIXTURES / "lockfiles/inputs/nested"
    files = {f"nested/{p}": (inputs / p).read_bytes() for p in ("package-lock.json", "Cargo.lock")}
    _, report = await scan(pipeline, {**files, "legacy/yarn.lock": SOURCE})
    assert report.outcome == "partial"
    assert {(o.step_key, o.reason_code, o.requirement) for o in report.omissions} == {
        ("submitted-sbom", "sbom_missing", "optional"),
        ("oci-image", "image_missing", "optional"),
    }
    (result,) = report.results
    assert (result.analyzer_key, result.outcome) == ("trivy-lockfiles", "partial")
    c = result.coverage
    assert (c.unit, c.expected, c.checked, c.skipped, c.failed) == ("file", 3, 2, 1, 0)
    assert "unsupported_format" in c.reason_codes
    assert any(
        f.location.name == "lodash" and f.vulnerability.lockfile_path == "nested/package-lock.json"
        for f in result.findings
    )
    provenance(result, pipeline.compose, ["trivy"], ["trivy-vuln"])


async def test_clean_ci_replay_and_duplicate_delivery(pipeline):
    request, report = await scan(pipeline, clean_lock())
    (result,) = report.results
    assert report.outcome == result.outcome == "completed"
    assert not result.findings and result.coverage.checked == result.coverage.expected == 1
    assert await pipeline.submit(request) == report.run_id
    await republish(pipeline, result.execution_id, WorkerPool.dependencies)
    _, barrier = await scan(pipeline, clean_lock())
    assert barrier.outcome == "completed"
    assert (await pipeline.report(report.run_id)) == report
    count = await pipeline.db.fetchval(
        "SELECT count(*) FROM analyzer_attempts WHERE execution_id=$1", result.execution_id
    )
    assert count == 1


async def test_two_submitted_sboms(pipeline):
    docs = [
        (name, media, (FIXTURES / "sbom" / name).read_bytes())
        for name, media in (("cyclonedx.json", CYCLONEDX), ("spdx.json", SPDX))
    ]
    _, report = await scan(pipeline, clean_lock(), sboms=docs)
    assert report.outcome == "completed", [(r.analyzer_key, r.reason_code) for r in report.results]
    results = [r for r in report.results if r.analyzer_key == "grype-sbom"]
    assert {(r.target.media_type, r.target.blob_sha256) for r in results} == {
        (media, sha256(data).hexdigest()) for _, media, data in docs
    }
    for result in results:
        assert result.outcome == "completed"
        assert result.coverage.checked == result.coverage.expected == 2
        assert any(
            f.location.purl == "pkg:npm/lodash@4.17.20"
            and f.rule_id in {"GHSA-35jh-r3h4-6jhm", "CVE-2021-23337"}
            for f in result.findings
        )
        provenance(result, pipeline.compose, ["grype"], ["grype"])


def image_metadata(repository, key, arch):
    return {
        "image": {"reference": f"{REGISTRY}/{repository}@{PINS[key]}"},
        "platform": {"os": "linux", "architecture": arch},
    }


@pytest.mark.parametrize("kind", ["index", "docker"])
async def test_image_manifest_and_platform(pipeline, kind):
    image = image_metadata("test/packages", kind, "arm64")
    _, report = await scan(pipeline, {}, image=image)
    assert report.outcome == "completed"
    (result,) = [r for r in report.results if r.analyzer_key == "trivy-image"]
    assert (
        result.outcome == "completed" and result.coverage.checked == result.coverage.expected == 1
    )
    assert result.target.image.reference == image["image"]["reference"]
    assert result.target.platform == result.scanned_image.platform
    assert (result.scanned_image.platform.os, result.scanned_image.platform.architecture) == (
        "linux",
        "arm64",
    )
    assert (
        result.scanned_image.upstream_manifest_digest == PINS["arm64" if kind == "index" else kind]
    )
    assert result.scanned_image.local_manifest_digest == PINS["arm64"]
    assert {"libssl3", "log4j-core"} <= {f.location.name.split(":")[-1] for f in result.findings}
    provenance(result, pipeline.compose, ["skopeo", "trivy"], ["trivy-vuln", "trivy-java"])


@pytest.mark.parametrize(
    ("repository", "arch"), [("ungranted/packages", "arm64"), ("test/packages", "s390x")]
)
async def test_rejected_optional_image_changes_outcome(pipeline, repository, arch):
    _, report = await scan(
        pipeline,
        clean_lock(),
        image=image_metadata(repository, "docker" if arch == "arm64" else "index", arch),
    )
    assert report.outcome == "partial"
    lock, result = report.results
    assert lock.outcome == "completed"
    assert (result.analyzer_key, result.outcome, result.reason_code) == (
        "trivy-image",
        "failed",
        "image_fetch_failed",
    )
    assert result.coverage.checked == 0 and not result.findings and result.scanned_image is None
