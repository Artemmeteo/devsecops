"""Opt-in Project Scan and Review with real analyzers and a private TLS registry."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import shutil
import tarfile
from collections.abc import AsyncIterator, Iterator, Mapping
from contextlib import asynccontextmanager, contextmanager
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import uuid4

import httpx
import pytest
from supply_chain_analyzer.runtime_files import releases
from supply_chain_analyzer.sbom import CYCLONEDX, SPDX

from agenticsec.api.project_schemas import (
    CreateRunRequest,
    RunCoverageResponse,
    RunReportResponse,
    SnapshotReceipt,
)
from agenticsec.project_runs.jobs import WorkerPool
from agenticsec.project_runs.project_pilot_profile import BETTERLEAKS_STEP
from agenticsec.project_runs.results import (
    ComponentVersion,
    Coverage,
    FileLocation,
    PackageLocation,
)
from agenticsec.project_runs.semgrep_profile import SEMGREP_CE_VERSION, SEMGREP_RULES, SEMGREP_STEP
from agenticsec.project_runs.targets import SbomTarget, SourceTreeTarget, target_id
from agenticsec.project_runs.trivy_profile import TRIVY_CONFIG_KEY, TRIVY_VERSION
from tests.test_project_pipeline_live import (
    PROJECT,
    ROOT,
    Compose,
    Pipeline,
    _docker,
    open_pipeline,
    republish,
    until,
)
from tests.test_project_pipeline_live import pipeline as pipeline

if TYPE_CHECKING:
    from project_review import models as review
    from project_review.application.budget import ReviewBudget
    from project_review.application.context import PreparedFinding
    from project_review.application.role_inputs import SupportedFinding

pytestmark = pytest.mark.skipif(
    os.environ.get("PROJECT_SCAN_TEST_SUPPLY_CHAIN_DOCKER") != "1",
    reason="enable PROJECT_SCAN_TEST_SUPPLY_CHAIN_DOCKER for the pinned TLS registry stack",
)
FIXTURES = ROOT / "services/supply-chain-analyzer/tests/fixtures"
LIVE = ROOT / "tests/fixtures/supply_chain_live"
ANALYSIS_SBOM = FIXTURES / "sbom/cyclonedx.json"
REGISTRY = "registry.supply-chain.test:5000"
PINS = {
    "index": "sha256:fc1eeb86ff9f497f0e030e25c759fb4cb627e55a376db0054daaa306ae684f57",
    "arm64": "sha256:f0fc32f394e2f13b01b87b4b795487964c175080b4024bc2d57ab685935589d6",
    "docker": "sha256:d13bd994b0a964f264ac8b8d201823f554b39c5890e97152872743489aaac23c",
}
DB_PIN = "e34ca61332e01c5672bb21c40efbd6881ecd30b7598e319db296e17a381bc01e"
SOURCE = b"private-source-live12"
PILOT_TOKEN = b"ghp_" + sha256(b"native-coverage-fixture").hexdigest()[:36].encode()
PILOT_PATH = "fixture-token.txt"
PILOT_EXCERPT = b"before two\nbefore one\nTOKEN=" + PILOT_TOKEN + b"\nafter one\nafter two"
PILOT_FILE = b"outside above\n" + PILOT_EXCERPT + b"\noutside below\n"
REVIEW_SERVICES = ("review-topology", "review-sender", "review-dlq")
REVIEW_OVERLAYS = (ROOT / "compose.project-review.yml", LIVE / "project-review.yml")
AUTH = base64.b64encode(b"fixture:synthetic-auth-live12")
FORBIDDEN = (
    SOURCE,
    PILOT_TOKEN,
    b"hmac-sha256:",
    b'"fingerprint"',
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


@contextmanager
def supply_stack(
    profile_id: str,
    pools: tuple[WorkerPool, ...],
    overlays: tuple[Path, ...],
    *,
    additional_services: tuple[str, ...] = (),
    additional_images: tuple[str, ...] = (),
    environment: Mapping[str, str] | None = None,
) -> Iterator[tuple[Compose, str, str]]:
    docker = shutil.which("docker")
    assert docker, "Docker Compose required"
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(
            (
                "AGENTICSEC_",
                "COMPOSE_",
                "EDUCATION_GATEWAY_",
                "OPENROUTER_",
                "POSTGRES_",
                "PROJECT_REVIEW_",
                "PROJECT_SCAN_",
                "PROJECT_SUPPLY_CHAIN_",
                "SECRET_SCANNER_",
            )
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
    for role in ("API", *(pool.value.upper() for pool in pools), *additional_images):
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
    owner, other = uuid4().hex, uuid4().hex
    env.update(
        POSTGRES_PASSWORD=uuid4().hex,
        PROJECT_SCAN_RABBITMQ_PASSWORD=uuid4().hex,
        PROJECT_SUPPLY_CHAIN_LAUNCHER_SHA256=launcher,
        PROJECT_SUPPLY_CHAIN_DEPENDENCIES_DB_SHA256=pin,
        PROJECT_SUPPLY_CHAIN_IMAGE_DB_SHA256=pin,
        AGENTICSEC_ENABLED_PROJECT_PROFILES=json.dumps(
            [{"profile_id": profile_id, "profile_version": 1}]
        ),
        AGENTICSEC_PROJECT_PIPELINE__DEPENDENCIES_CAPACITY="8",
        AGENTICSEC_PROJECT_PIPELINE__IMAGE_CAPACITY="4",
        AGENTICSEC_PROJECT_PIPELINE__STARTUP_TIMEOUT_SECONDS="180",
        AGENTICSEC_PROJECT_RABBITMQ_QUEUE_TTL_MS="300000",
        AGENTICSEC_SNAPSHOT_UPLOAD_GRANTS=json.dumps(
            [
                {"project_id": project, "token_sha256": sha256(token.encode()).hexdigest()}
                for project, token in ((PROJECT, owner), ("another-project", other))
            ]
        ),
        PROJECT_SUPPLY_CHAIN_REGISTRY_GRANTS=json.dumps(
            [{"project_id": PROJECT, "registry": REGISTRY, "repository_prefix": "test"}]
        ),
    )
    env.update(environment or {})
    compose = Compose(
        docker,
        f"supply-live-{uuid4().hex}",
        LIVE / "compose.yml",
        env,
        overlays,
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
            *(f"project-worker-{pool.value}" for pool in pools),
            *additional_services,
            deadline=300,
        )
        compose.wait_for_consumers(pools, timeout=200)
        yield compose, owner, other
    finally:
        try:
            check_private(compose.run("logs", "--no-color").encode())
        finally:
            compose.run("down", "--volumes", "--remove-orphans", deadline=150)


SUPPLY_OVERLAY = ROOT / "compose.project-scan-supply-chain.yml"


@pytest.fixture(scope="module")
def stack():
    with supply_stack(
        "supply-chain-pilot", (WorkerPool.dependencies, WorkerPool.image), (SUPPLY_OVERLAY,)
    ) as resources:
        yield resources


def check_checkout(compose: Compose, service: str, package: str | None = None) -> None:
    paths = [ROOT / "pyproject.toml", ROOT / "uv.lock", *(ROOT / "src/agenticsec").rglob("*.py")]
    if package:
        directory = ROOT / "services" / package
        paths.extend([directory / "pyproject.toml", *(directory / "src").rglob("*.py")])
    if package == "secret-scanner":
        paths.append(ROOT / "services/secret-scanner/scanners/betterleaks-catalog.json")
    check_image_files(compose, service, {str(path.relative_to(ROOT)): path for path in paths})


def check_image_files(compose: Compose, service: str, files: Mapping[str, Path]) -> None:
    expected = [
        f"{sha256(source.read_bytes()).hexdigest()}  {path}" for path, source in files.items()
    ]
    assert (
        compose.run("exec", "-T", "-w", "/app", service, "sha256sum", *files).splitlines()
        == expected
    )


def check_scanner_checkout(compose: Compose) -> None:
    package = ROOT / "services/secret-scanner"
    files = {
        str(path.relative_to(package)): path
        for path in (
            package / "pyproject.toml",
            package / "uv.lock",
            *(package / "src").rglob("*.py"),
        )
    }
    check_image_files(compose, "project-secret-scanner", files)
    check_image_files(
        compose,
        "project-betterleaks",
        files
        | {
            "catalog.json": package / "scanners/betterleaks-catalog.json",
            "betterleaks.toml": package / "scanners/betterleaks.toml",
        },
    )


@asynccontextmanager
async def open_project_analysis(
    *,
    profile_id: str = "project-analysis",
    additional_overlays: tuple[Path, ...] = (),
    additional_services: tuple[str, ...] = (),
    environment: Mapping[str, str] | None = None,
    api_package: str | None = None,
) -> AsyncIterator[Pipeline]:
    workers = {
        WorkerPool.code: "code-analyzer",
        WorkerPool.config: "config-analyzer",
        WorkerPool.dependencies: "supply-chain-analyzer",
        WorkerPool.image: "supply-chain-analyzer",
    }
    extra_images = ()
    if profile_id == "project-pilot":
        workers[WorkerPool.secret] = "secret-scanner"
        extra_images = ("SCANNER", "BETTERLEAKS")
    overlays = (
        ROOT / "compose.project-scan-code.yml",
        ROOT / "compose.project-scan-config.yml",
        SUPPLY_OVERLAY,
        LIVE / "project-analysis.yml",
        *additional_overlays,
    )
    with supply_stack(
        profile_id,
        tuple(workers),
        overlays,
        additional_services=additional_services,
        additional_images=extra_images,
        environment=environment,
    ) as (compose, owner, other):
        check_checkout(compose, "app", api_package)
        for pool, analyzer in workers.items():
            check_checkout(compose, f"project-worker-{pool.value}", analyzer)
        if profile_id == "project-pilot":
            check_scanner_checkout(compose)
        async with open_pipeline(compose, owner, other) as client:
            yield client


@pytest.fixture
async def project_analysis_pipeline() -> AsyncIterator[Pipeline]:
    async with open_project_analysis() as client:
        yield client


@pytest.fixture
async def project_analysis_review_pipeline() -> AsyncIterator[Pipeline]:
    async with open_project_analysis(
        additional_overlays=REVIEW_OVERLAYS,
        additional_services=REVIEW_SERVICES,
        environment={"AGENTICSEC_PROJECT_REVIEW": "{}"},
        api_package="project-review",
    ) as client:
        yield client


async def private_response(response: httpx.Response) -> None:
    check_private(await response.aread())


async def scan(pipe: Pipeline, files, *, sboms=(), image=None, profile_id="supply-chain-pilot"):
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
        profile_id=profile_id,
        profile_version=1,
        ci_run_id=uuid4().hex,
    )
    run = await pipe.submit(request)
    status = await until(
        lambda: pipe.status(run),
        lambda s: s.status == "finished",
        f"{profile_id} report",
        deadline_seconds=320,
    )
    report = await pipe.report(run)
    assert (status.run_id, status.snapshot_id, status.profile_id, status.profile_version) == (
        run,
        receipt.snapshot_id,
        request.profile_id,
        1,
    )
    assert (report.run_id, report.snapshot_id, report.profile_id, report.profile_version) == (
        run,
        receipt.snapshot_id,
        request.profile_id,
        1,
    )
    assert len(status.executions) == len(report.results)
    assert all(e.status == "finished" for e in status.executions)
    assert {(e.execution_id, e.target_id, e.analyzer_key) for e in status.executions} == {
        (r.execution_id, target_id(r.target), r.analyzer_key) for r in report.results
    }
    for result in report.results:
        assert result.target_id == target_id(result.target)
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
    check_image(result, pipeline.compose, image, kind)


def check_image(result, compose, image, kind):
    assert result.outcome == "completed"
    assert (result.coverage.unit, result.coverage.checked, result.coverage.expected) == (
        "image",
        1,
        1,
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
    provenance(result, compose, ["skopeo", "trivy"], ["trivy-vuln", "trivy-java"])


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


async def scan_project_analysis(
    pipe: Pipeline,
    *,
    profile_id: str = "project-analysis",
    extra_files: Mapping[str, bytes] | None = None,
) -> tuple[CreateRunRequest, RunReportResponse]:
    dockerfile = ROOT / "services/config-analyzer/tests/fixtures/trivy/inputs/clean/Dockerfile"
    files = {
        "main.py": b"# " + SOURCE + b"\nvalue = 1\n",
        "Dockerfile": dockerfile.read_bytes(),
        **clean_lock(),
        **(extra_files or {}),
    }
    return await scan(
        pipe,
        files,
        sboms=[("cyclonedx.json", CYCLONEDX, ANALYSIS_SBOM.read_bytes())],
        image=image_metadata("test/packages", "index", "arm64"),
        profile_id=profile_id,
    )


def check_project_analysis_report(pipe: Pipeline, report: RunReportResponse) -> None:
    assert report.outcome == "partial" and not report.omissions
    assert [r.analyzer_key for r in report.results] == [
        SEMGREP_STEP.analyzer_key,
        TRIVY_CONFIG_KEY,
        "trivy-lockfiles",
        "grype-sbom",
        "trivy-image",
    ]
    assert len({r.execution_id for r in report.results}) == 5
    assert len({r.result_id for r in report.results}) == 5
    code, config, lock, sbom, oci = report.results
    assert code.target == config.target == lock.target == SourceTreeTarget()
    assert sbom.target == SbomTarget(
        media_type=CYCLONEDX, blob_sha256=sha256(ANALYSIS_SBOM.read_bytes()).hexdigest()
    )
    for result in report.results:
        assert result.coverage.has_full_counts
    assert [(r.coverage.unit, r.coverage.checked) for r in report.results] == [
        ("file", 1),
        ("file", 1),
        ("file", 1),
        ("component", 2),
        ("image", 1),
    ]
    assert code.outcome == lock.outcome == sbom.outcome == "completed"
    assert not (code.findings or config.findings or lock.findings)
    assert code.provenance == (
        ComponentVersion(kind="tool", name="semgrep", version=SEMGREP_CE_VERSION),
        ComponentVersion(
            kind="rules",
            name=SEMGREP_RULES.bundle_id,
            version=SEMGREP_RULES.version,
            sha256=SEMGREP_RULES.sha256,
        ),
    )
    assert config.outcome == "partial" and config.reason_code == "inline_suppressions_unobservable"
    assert config.coverage.limitations == ("inline_suppressions_unobservable",)
    trivy = json.loads((ROOT / "services/config-analyzer/trivy-release.json").read_bytes())
    machine = pipe.compose.run("exec", "-T", "project-worker-config", "uname", "-m")
    arch = {"aarch64": "arm64", "x86_64": "amd64"}[machine]
    assert config.provenance == (
        ComponentVersion(
            kind="tool",
            name="trivy",
            version=TRIVY_VERSION,
            sha256=trivy["linux"][arch]["binary_sha256"],
        ),
        ComponentVersion(kind="rules", name="trivy-embedded-checks", version=TRIVY_VERSION),
    )
    provenance(lock, pipe.compose, ["trivy"], ["trivy-vuln"])
    assert any(f.location.purl == "pkg:npm/lodash@4.17.20" for f in sbom.findings)
    provenance(sbom, pipe.compose, ["grype"], ["grype"])
    check_image(oci, pipe.compose, image_metadata("test/packages", "index", "arm64"), "index")


async def test_project_analysis_one_run_in_four_pools(project_analysis_pipeline: Pipeline) -> None:
    pipe = project_analysis_pipeline
    request, report = await scan_project_analysis(pipe)
    check_project_analysis_report(pipe, report)

    response = await pipe.api.get(f"/api/v1/runs/{report.run_id}/report/coverage")
    coverage = RunCoverageResponse.model_validate_json(response.raise_for_status().content)
    assert (coverage.run_id, coverage.snapshot_id) == (report.run_id, report.snapshot_id)
    assert [(r.execution_id, r.result_id) for r in coverage.results] == [
        (r.execution_id, r.result_id) for r in report.results
    ]
    replay = await pipe.submit(request)
    assert replay == report.run_id
    assert await pipe.report(replay) == report


class AnalysisReviewRoles:
    def __init__(self, supported_ref: review.FindingRef | None = None) -> None:
        self.supported_ref = supported_ref
        self.verified: SupportedFinding | None = None
        self.budget: ReviewBudget | None = None
        self.admitted: list[str] = []
        self.writer_attempts = 0

    async def verify(
        self, findings: tuple[PreparedFinding, ...], *, budget: ReviewBudget
    ) -> tuple[tuple[review.AssessedFinding, ...], review.RoleProvenance]:
        from project_review import models as review

        await budget.reserve(10)
        self.admitted.append("verifier")
        if self.supported_ref is None:
            self.supported_ref = findings[0].finding.ref
        assessments = []
        for item in findings:
            if item.excerpt:
                kind = "source_excerpt"
            elif isinstance(item.finding.location, review.PackageLocation):
                kind = "package_metadata"
            else:
                kind = "image_metadata"
            supported = item.finding.ref == self.supported_ref
            assessment = review.AssessedFinding(
                finding_ref=item.finding.ref,
                evidence_kind=kind,
                excerpt_ref=item.excerpt.ref if item.excerpt else None,
                verdict="supported" if supported else "insufficient_evidence",
                rationale=(
                    "Предоставленные данные подтверждают срабатывание правила."
                    if supported
                    else "Для подтверждения недостаточно данных."
                ),
            )
            if item.finding.rule_id == "github-pat":
                assert item.finding.status == "rule_match_not_validated"
                assert item.excerpt is not None
                assert item.excerpt.ref == review.ExcerptRef(
                    finding_ref=item.finding.ref, path=PILOT_PATH, start_line=2, end_line=6
                )
                if item.excerpt.text.encode() != PILOT_EXCERPT:
                    pytest.fail("unexpected Betterleaks snapshot excerpt", pytrace=False)
            if supported:
                self.verified = (item, assessment)
                self.budget = budget
            assessments.append(assessment)
        return tuple(assessments), review.RoleProvenance(
            role="evidence_verifier",
            prompt_version=3,
            provider="openrouter",
            requested_model_id="fake",
        )

    async def recommend(
        self,
        group_id: str,
        supported: tuple[SupportedFinding, ...],
        coverage: review.ReviewCoverageSummary,
        *,
        budget: ReviewBudget,
    ) -> tuple[tuple[review.Recommendation, ...], review.RoleProvenance]:
        from project_review import models as review

        self.writer_attempts += 1
        assert budget is self.budget
        await budget.reserve(10)
        self.admitted.append("writer")
        ((item, verdict),) = supported
        assert (item, verdict) == self.verified
        assert verdict.verdict == "supported"
        return (
            review.Recommendation(
                group_id=group_id,
                action="Проверьте находку вручную.",
                priority="medium",
                rationale="После срабатывания правила необходимо оценить риск.",
                finding_refs=(verdict.finding_ref,),
                excerpt_refs=(verdict.excerpt_ref,) if verdict.excerpt_ref else (),
            ),
        ), review.RoleProvenance(
            role="recommendation_writer",
            prompt_version=2,
            provider="openrouter",
            requested_model_id="fake",
        )


def check_review_result(
    result: review.ReviewResultV2,
    report: RunReportResponse,
    roles: AnalysisReviewRoles,
    max_requests: int,
) -> None:
    assert (
        result.scan.project_id,
        result.scan.run_id,
        result.scan.snapshot_id,
        result.scan.profile_id,
        result.scan.profile_version,
    ) == (PROJECT, report.run_id, report.snapshot_id, report.profile_id, report.profile_version)
    summary = result.coverage_summary
    assert summary.outcome == report.outcome == "partial"
    assert [o.model_dump() for o in summary.omissions] == [o.model_dump() for o in report.omissions]
    identity = {"execution_id", "result_id", "analyzer_key", "target_id", "outcome", "reason_code"}
    for execution, scanned in zip(summary.executions, report.results, strict=True):
        assert execution.model_dump(include=identity) == scanned.model_dump(include=identity)
        assert execution.coverage.model_dump(exclude_defaults=True) == scanned.coverage.model_dump(
            exclude_defaults=True
        )
    (config,) = [
        execution for execution in summary.executions if execution.analyzer_key == TRIVY_CONFIG_KEY
    ]
    assert config.outcome == "partial" and config.reason_code == "inline_suppressions_unobservable"
    assert config.coverage.has_full_counts
    assert config.coverage.limitations == ("inline_suppressions_unobservable",)

    scan_refs = {
        (execution.execution_id, execution.result_id, finding.finding_id)
        for execution in report.results
        for finding in execution.findings
    }
    supported = []
    for batch in result.batches:
        for item in batch.assessments:
            ref = item.finding_ref
            assert (ref.execution_id, ref.result_id, ref.finding_id) in scan_refs
            if item.status == "assessed" and item.verdict == "supported":
                supported.append((batch.group_id, item))
    ((group_id, verdict),) = supported
    assert roles.verified is not None
    assert verdict == roles.verified[1]
    assert verdict.finding_ref == roles.supported_ref
    assert roles.writer_attempts == 1
    assert not result.over_budget_groups
    assert roles.budget is not None and roles.budget.limits.max_requests == max_requests
    if max_requests == 1:
        assert roles.admitted == ["verifier"]
        assert result.outcome == "partial"
        assert not result.recommendations
        (gap,) = result.recommendation_gaps
        assert gap.finding_ref == verdict.finding_ref
        assert gap.reason == "review_request_budget_exhausted"
        return

    assert roles.admitted.count("writer") == 1
    assert result.outcome == "completed"
    assert not result.recommendation_gaps
    (recommendation,) = result.recommendations
    assert recommendation.finding_refs == (verdict.finding_ref,)
    assert group_id == recommendation.group_id
    assert recommendation.excerpt_refs == ((verdict.excerpt_ref,) if verdict.excerpt_ref else ())


@pytest.mark.skipif(
    os.getenv("PROJECT_REVIEW_TEST_DOCKER") != "1",
    reason="enable PROJECT_REVIEW_TEST_DOCKER for Project Review on the Supply Chain stack",
)
async def test_project_analysis_to_review(
    project_analysis_review_pipeline: Pipeline, caplog: pytest.LogCaptureFixture, tmp_path: Path
) -> None:
    from project_review import models as review

    pipe = project_analysis_review_pipeline
    _, report = await scan_project_analysis(pipe)
    check_project_analysis_report(pipe, report)
    rows = await pipe.db.fetch(
        "SELECT id, worker_pool FROM analyzer_executions WHERE run_id=$1 ORDER BY plan_order",
        report.run_id,
    )
    assert [tuple(row) for row in rows] == list(
        zip(
            (result.execution_id for result in report.results),
            ("code", "config", "dependencies", "dependencies", "image"),
            strict=True,
        )
    )

    base = f"/api/v1/runs/{report.run_id}"
    coverage_path = base + "/report/coverage"
    coverage_response = (await pipe.api.get(coverage_path)).raise_for_status()
    coverage = RunCoverageResponse.model_validate_json(coverage_response.content)
    assert (coverage.run_id, coverage.snapshot_id) == (report.run_id, report.snapshot_id)
    assert [(r.execution_id, r.result_id, r.coverage_detail) for r in coverage.results] == [
        (r.execution_id, r.result_id, r.coverage_detail) for r in report.results
    ]

    (sbom,) = [result for result in report.results if result.analyzer_key == "grype-sbom"]
    finding = next(
        (
            finding
            for finding in sbom.findings
            if isinstance(finding.location, PackageLocation)
            and finding.location.purl == "pkg:npm/lodash@4.17.20"
            and finding.rule_id in {"GHSA-35jh-r3h4-6jhm", "CVE-2021-23337"}
        ),
        None,
    )
    assert finding is not None, "Grype must report the lodash advisory from the SBOM fixture"
    supported_ref = review.FindingRef(
        execution_id=sbom.execution_id, result_id=sbom.result_id, finding_id=finding.finding_id
    )
    await check_saved_review(pipe, report, supported_ref, caplog, tmp_path)
    assert (await pipe.api.get(coverage_path)).raise_for_status().json() == coverage_response.json()


async def check_saved_review(
    pipe: Pipeline,
    report: RunReportResponse,
    supported_ref: review.FindingRef | None,
    caplog: pytest.LogCaptureFixture,
    tmp_path: Path,
    *,
    max_requests: int | None = None,
) -> review.ReviewResultV2:
    from project_review.application.context import ReviewContextPreparer
    from project_review.application.context_workflow import ContextReviewWorkflow
    from project_review.models import ReviewResultV2

    from agenticsec.api.project_review_schemas import ReviewAccepted, ReviewStatusResponse
    from agenticsec.bootstrap.project_review import run_worker
    from agenticsec.config import ProjectReviewSettings, RabbitSettings, Settings
    from agenticsec.infrastructure.project_review.snapshot_evidence import SnapshotEvidenceReader
    from agenticsec.project_inputs.local_reader import LocalSnapshotReader

    base = f"/api/v1/runs/{report.run_id}"
    roles = AnalysisReviewRoles(supported_ref)
    compose = pipe.compose
    snapshots_dir = tmp_path / "snapshots"
    if not snapshots_dir.exists():
        snapshots_dir.mkdir()
        compose.run(
            "cp", "--archive=false", "app:/var/lib/agenticsec/snapshots/.", str(snapshots_dir)
        )
    pg_port, rabbit_port = compose.port("postgres", 5432), compose.port("rabbitmq", 5672)
    pg_password = compose.env["POSTGRES_PASSWORD"]
    rabbit_password = compose.env["PROJECT_SCAN_RABBITMQ_PASSWORD"]
    worker_config = json.loads(compose.env["AGENTICSEC_PROJECT_REVIEW"])
    if max_requests is not None:
        worker_config["budget_max_requests"] = max_requests
    review_settings = ProjectReviewSettings.model_validate(worker_config)
    settings = Settings(
        database_dsn=f"postgresql://agenticsec:{pg_password}@127.0.0.1:{pg_port}/agenticsec",
        project_review=review_settings,
        snapshot_upload_grants=json.loads(compose.env["AGENTICSEC_SNAPSHOT_UPLOAD_GRANTS"]),
        snapshot_root=snapshots_dir,
        _env_file=None,
    )
    snapshots = LocalSnapshotReader(snapshots_dir, settings.snapshot_project_ids)
    workflow = ContextReviewWorkflow(
        ReviewContextPreparer(SnapshotEvidenceReader(snapshots)), roles, roles, max_groups=20
    )
    rabbit = RabbitSettings(
        url=f"amqp://scan:{rabbit_password}@127.0.0.1:{rabbit_port}/project-scan",
        queue_ttl_ms=int(compose.env["AGENTICSEC_PROJECT_RABBITMQ_QUEUE_TTL_MS"]),
        _env_file=None,
    )
    reviews_path = base + "/reviews"
    headers = {"Idempotency-Key": uuid4().hex}
    accepted = await pipe.api.post(reviews_path, headers=headers)
    assert accepted.status_code == 202
    receipt = ReviewAccepted.model_validate_json(accepted.content)
    location = accepted.headers["Location"]
    assert location == f"/api/v1/reviews/{receipt.review_id}"

    async def read_review() -> ReviewStatusResponse:
        response = await pipe.api.get(location)
        return ReviewStatusResponse.model_validate_json(response.raise_for_status().content)

    caplog.set_level("INFO")
    stop = asyncio.Event()
    try:
        async with asyncio.timeout(60), asyncio.TaskGroup() as group:
            group.create_task(
                run_worker(
                    settings,
                    rabbit,
                    stop,
                    workflow=workflow,
                )
            )
            try:
                final = await until(
                    read_review, lambda row: row.status in ("finished", "failed"), "stored review"
                )
            finally:
                stop.set()
    finally:
        check_private(caplog.text.encode())

    assert final.status == "finished", final.error_code
    assert (final.review_id, final.run_id, final.snapshot_id, final.workflow_version) == (
        receipt.review_id,
        report.run_id,
        report.snapshot_id,
        2,
    )
    assert isinstance(final.result, ReviewResultV2)
    assert (final.result.review_id, final.result.schema_version, final.result.workflow_version) == (
        receipt.review_id,
        2,
        2,
    )
    check_review_result(final.result, report, roles, review_settings.budget_max_requests)

    replay = await pipe.api.post(reviews_path, headers=headers)
    assert replay.status_code == 202 and replay.headers["Location"] == location
    assert ReviewAccepted.model_validate_json(replay.content) == ReviewAccepted(
        review_id=receipt.review_id, status="finished"
    )
    assert await read_review() == final

    stored = await pipe.db.fetchrow(
        """SELECT result::text, review_budget_max_requests, model_requests_used,
                  model_tokens_charged, attempt_count, execution_lease_token IS NULL
                  AND execution_lease_expires_at IS NULL AS released
           FROM project_reviews WHERE review_id=$1 AND run_id=$2 AND status='finished'""",
        receipt.review_id,
        report.run_id,
    )
    assert stored is not None
    check_private(stored["result"].encode())
    assert ReviewResultV2.model_validate_json(stored["result"], strict=True) == final.result
    assert stored["released"] and stored["attempt_count"] == 1
    assert stored["review_budget_max_requests"] == review_settings.budget_max_requests
    assert stored["model_requests_used"] == len(roles.admitted)
    assert stored["model_tokens_charged"] == 10 * len(roles.admitted)

    foreign = {"Authorization": f"Bearer {pipe.other}"}
    assert (await pipe.api.post(reviews_path, headers=headers | foreign)).status_code == 404
    assert (await pipe.api.get(location, headers=foreign)).status_code == 404
    assert await pipe.report(report.run_id) == report
    return final.result


@pytest.mark.skipif(
    os.getenv("PROJECT_SCAN_TEST_SECRET_DOCKER") != "1",
    reason="enable PROJECT_SCAN_TEST_SECRET_DOCKER for the pinned Betterleaks stack",
)
async def test_project_pilot_to_review(caplog: pytest.LogCaptureFixture, tmp_path: Path) -> None:
    from project_review import models as review

    environment = {
        "AGENTICSEC_PROJECT_PIPELINE__SECRET_CAPACITY": "8",
        "PROJECT_SCAN_BETTERLEAKS_HMAC_KEY": uuid4().hex + uuid4().hex,
        "AGENTICSEC_PROJECT_REVIEW": "{}",
    }
    async with open_project_analysis(
        profile_id="project-pilot",
        additional_overlays=(
            ROOT / "compose.project-scan-secret.yml",
            LIVE / "project-pilot.yml",
            *REVIEW_OVERLAYS,
        ),
        additional_services=REVIEW_SERVICES,
        environment=environment,
        api_package="project-review",
    ) as pipe:
        request, report = await scan_project_analysis(
            pipe,
            profile_id="project-pilot",
            extra_files={PILOT_PATH: PILOT_FILE},
        )
        assert not report.omissions
        assert await pipe.submit(request) == report.run_id
        check_project_analysis_report(
            pipe, report.model_copy(update={"results": report.results[:-1]})
        )
        assert len({r.execution_id for r in report.results}) == 6
        assert len({r.result_id for r in report.results}) == 6
        pools = await pipe.db.fetch(
            "SELECT id, worker_pool FROM analyzer_executions WHERE run_id=$1 ORDER BY plan_order",
            report.run_id,
        )
        assert [tuple(row) for row in pools] == list(
            zip(
                (result.execution_id for result in report.results),
                ("code", "config", "dependencies", "dependencies", "image", "secret"),
                strict=True,
            )
        )
        secret = report.results[-1]
        assert secret.analyzer_key == BETTERLEAKS_STEP.analyzer_key
        assert secret.target == SourceTreeTarget()
        assert secret.outcome == "partial" and not secret.artifacts
        # Betterleaks excludes package-lock.json by policy. Trivy covers that lockfile.
        assert secret.coverage == Coverage(
            unit="file",
            expected=5,
            checked=4,
            skipped=1,
            failed=0,
            reason_codes=("unsupported_type",),
        )
        assert secret.provenance == (
            ComponentVersion(kind="tool", name="betterleaks", version="1.9.0"),
            ComponentVersion(kind="rules", name="betterleaks", version="native-1.9.0"),
        )
        (finding,) = [item for item in secret.findings if item.rule_id == "github-pat"]
        assert (finding.rule_id, finding.severity, finding.location) == (
            "github-pat",
            "unknown",
            FileLocation(path=PILOT_PATH, start_line=4, end_line=4),
        )
        coverage_path = f"/api/v1/runs/{report.run_id}/report/coverage"
        coverage = RunCoverageResponse.model_validate_json(
            (await pipe.api.get(coverage_path)).raise_for_status().content
        )
        assert (coverage.run_id, coverage.snapshot_id) == (report.run_id, report.snapshot_id)
        assert [(r.execution_id, r.result_id, r.coverage_detail) for r in coverage.results] == [
            (r.execution_id, r.result_id, r.coverage_detail) for r in report.results
        ]

        supported_ref = review.FindingRef(
            execution_id=secret.execution_id,
            result_id=secret.result_id,
            finding_id=finding.finding_id,
        )
        complete = await check_saved_review(pipe, report, supported_ref, caplog, tmp_path)
        assert complete.recommendations[0].excerpt_refs == (
            review.ExcerptRef(finding_ref=supported_ref, path=PILOT_PATH, start_line=2, end_line=6),
        )
        limited = await check_saved_review(pipe, report, None, caplog, tmp_path, max_requests=1)
        assert limited.review_id != complete.review_id
        assert limited.scan == complete.scan
        assert (complete.outcome, limited.outcome) == ("completed", "partial")

        await republish(pipe, secret.execution_id, WorkerPool.secret)
        # One secret consumer with prefetch=1 settles the redelivery before this next run.
        barrier = await pipe.submit(request.model_copy(update={"ci_run_id": uuid4().hex}))
        await until(
            lambda: pipe.status(barrier),
            lambda status: status.status == "finished",
            "secret queue redelivery barrier",
            deadline_seconds=320,
        )
        attempts = await pipe.db.fetch(
            """SELECT a.id, a.result_id, e.final_attempt_id FROM analyzer_attempts a
               JOIN analyzer_executions e ON e.id=a.execution_id WHERE e.id=$1""",
            secret.execution_id,
        )
        assert [tuple(row) for row in attempts] == [
            (secret.attempt_id, secret.result_id, secret.attempt_id)
        ]
        assert await pipe.report(report.run_id) == report
        assert (
            RunCoverageResponse.model_validate_json(
                (await pipe.api.get(coverage_path)).raise_for_status().content
            )
            == coverage
        )
