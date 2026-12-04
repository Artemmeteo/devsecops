import asyncio
import hashlib
import io
import json
import os
import shutil
import sys
import tarfile
import zipfile
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from supply_chain_analyzer.application.ports.scanning import CliLimits
from supply_chain_analyzer.databases import DatabaseBundle, DatabaseEntry, DatabaseManifest
from supply_chain_analyzer.grype import GrypeSbomScanner, GrypeSettings, grype_arguments
from supply_chain_analyzer.models import ScannerFailure, ScanReport
from supply_chain_analyzer.oci_layout import verify_local_layout
from supply_chain_analyzer.oci_manifest import OCI_MANIFEST, validate_image_manifest
from supply_chain_analyzer.registry import AuthorizedReference, ResolvedImage
from supply_chain_analyzer.runtime_files import RUNTIME, releases
from supply_chain_analyzer.sbom import CYCLONEDX
from supply_chain_analyzer.trivy_fs import TrivyFsSettings, TrivyLockfileScanner, trivy_fs_arguments

from agenticsec.bootstrap import supply_chain_worker as worker
from agenticsec.infrastructure.analyzers import cli
from agenticsec.infrastructure.analyzers.supply_chain_cli import SupplyChainCliRunner

_FIXTURES = Path(__file__).resolve().parents[1] / "services/supply-chain-analyzer/tests/fixtures"
_LIMITS = CliLimits(timeout_seconds=10, max_stdout_bytes=1024, max_stderr_bytes=1024)


@pytest.fixture
def runner(tmp_path):
    entry = DatabaseEntry(
        name="trivy-vuln",
        schema_version=2,
        built_at=datetime.now(UTC),
        source="test",
        database_sha256="0" * 64,
        metadata_sha256="a" * 64,
    )
    manifest = DatabaseManifest(
        format_version=1, databases=(entry, entry.model_copy(update={"name": "grype"}))
    )
    bundle = DatabaseBundle(tmp_path / "bundle", "a" * 64, manifest)
    for name in ("jobs", "scratch", "jobs/input"):
        (tmp_path / name).mkdir(mode=0o700)
    return SupplyChainCliRunner(
        "fs",
        tmp_path / "trivy",
        tmp_path / "launcher",
        tmp_path / "jobs",
        tmp_path / "scratch",
        tmp_path / "secret",
        bundle,
        timedelta(days=1),
    )


async def test_fixed_command_environment_release_and_scratch(runner, monkeypatch):
    runner = replace(runner, mode="sbom")
    cwd = runner.workspace / "input"
    monkeypatch.setenv("REGISTRY_AUTH_FILE", "private-source")
    calls = []

    async def execute(argv, *, cwd, env, limits):
        calls.append(argv)
        assert tuple(argv[:1]) == (str(runner.launcher),)
        assert argv[2] == env["GRYPE_DB_CACHE_DIR"] == str(runner.cache)
        assert argv[4] == str(runner.forbidden_file) and argv[4] not in argv[6:]
        assert set(env) == {"HOME", "XDG_CACHE_HOME", "TMPDIR", "GRYPE_DB_CACHE_DIR"}
        assert argv[8] == str(RUNTIME / "grype.json")
        assert argv[-1] == f"cyclonedx-json={env['TMPDIR']}/inventory.json"
        (Path(env["TMPDIR"]) / "inventory.json").write_bytes(b"{}")
        return cli.CliResult(0, b"{}", b"")

    monkeypatch.setattr(cli, "run_cli", execute)
    args = grype_arguments(runner.binary, cwd)
    for argv, work in [((*args, "--config", "private"), cwd), (args, runner.workspace.parent)]:
        result = await runner.run(argv, cwd=work, limits=_LIMITS)
        assert isinstance(result, ScannerFailure) and result.code == "invalid_input"
    good = await runner.run(args, cwd=cwd, limits=_LIMITS)
    assert not isinstance(good, ScannerFailure) and good.exit_code == 0
    assert len(calls) == 1 and (cwd / "inventory.json").read_bytes() == b"{}"
    assert list(runner.scratch_root.iterdir()) == []


async def test_expired_release_stops_before_cli(runner):
    runner = replace(runner, max_age=timedelta(microseconds=1))
    result = await runner.run(
        trivy_fs_arguments(runner.binary, runner.cache, _LIMITS),
        cwd=runner.workspace / "input",
        limits=_LIMITS,
    )
    assert isinstance(result, ScannerFailure) and result.code == "database_unavailable"


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
async def test_runner_caps_each_stream_with_safe_failure(runner, stream):
    runner.launcher.write_text(
        f"#!{sys.executable}\nimport sys\nsys.{stream}.write('private'*1000)\n"
    )
    runner.launcher.chmod(0o700)
    result = await runner.run(
        trivy_fs_arguments(runner.binary, runner.cache, _LIMITS),
        cwd=runner.workspace / "input",
        limits=_LIMITS,
    )
    assert isinstance(result, ScannerFailure) and result.code == "cli_output_limit"
    assert "private" not in repr(result)
    assert not list(runner.scratch_root.iterdir())


async def test_runner_cancel_reaps_process_and_removes_scratch(runner):
    cwd = runner.workspace / "input"
    runner.launcher.write_text(
        f"#!{sys.executable}\nimport os,time\nfrom pathlib import Path\n"
        "Path('pid').write_text(str(os.getpid()))\ntime.sleep(30)\n"
    )
    runner.launcher.chmod(0o700)
    task = asyncio.create_task(
        runner.run(
            trivy_fs_arguments(runner.binary, runner.cache, _LIMITS), cwd=cwd, limits=_LIMITS
        )
    )
    async with asyncio.timeout(5):
        while not (cwd / "pid").is_file():  # noqa: ASYNC110 - child signals readiness via a file.
            await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    with pytest.raises(ProcessLookupError):
        os.kill(int((cwd / "pid").read_text()), 0)
    assert not list(runner.scratch_root.iterdir())


def test_platform_pins_and_substituted_binary(tmp_path, monkeypatch):
    manifest = releases()
    assert {k: v.version for k, v in manifest.items()} == {
        "trivy": "0.77.0",
        "grype": "0.122.1",
        "skopeo": "1.25.2",
    }
    for release in manifest.values():
        assert set(release.artifacts) == {"linux/amd64", "linux/arm64"}
        assert all(v.url.startswith("https://") for v in release.artifacts.values())
    (tmp_path / "trivy").write_bytes(b"private")
    (tmp_path / "trivy").chmod(0o700)
    settings = worker.WorkerSettings(
        workspace=tmp_path,
        scratch_root=tmp_path,
        max_scratch_bytes=1,
        binary_dir=tmp_path,
        launcher=tmp_path / "launcher",
        launcher_sha256="0" * 64,
        database_root=tmp_path,
        database_manifest_sha256="0" * 64,
        max_age=timedelta(days=1),
        limits=_LIMITS,
    )
    monkeypatch.setattr(worker.platform, "machine", lambda: "aarch64")
    monkeypatch.setattr(worker.platform, "system", lambda: "Linux")
    monkeypatch.setattr(worker, "_readonly", lambda p: None)
    with pytest.raises(worker.ReadinessError, match=r"^tool_checksum_invalid$"):
        worker._tool(settings, "trivy")


def test_workspace_and_auth_mount_cannot_overlap(runner):
    nested = runner.workspace / "input"
    with pytest.raises(worker.ReadinessError, match="worker_mount_overlap"):
        worker._separate(runner.workspace, nested)
    with pytest.raises(worker.ReadinessError, match="immutable_mount_required"):
        worker._readonly(runner.workspace)


def _test_image(path):
    blobs = path / "blobs" / "sha256"
    blobs.mkdir(parents=True)

    def store(raw, media):
        digest = hashlib.sha256(raw).hexdigest()
        (blobs / digest).write_bytes(raw)
        return {"digest": "sha256:" + digest, "size": len(raw), "mediaType": media}

    jar = io.BytesIO()
    with zipfile.ZipFile(jar, "w") as archive:
        archive.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        archive.writestr(
            "META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties",
            "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n",
        )
    tar = io.BytesIO()
    with tarfile.open(fileobj=tar, mode="w") as layer:
        for name, data in {
            "etc/debian_version": b"12.5\n",
            "var/lib/dpkg/status": (
                b"Package: fixture\nVersion: 1.0\nStatus: install ok installed\n"
                b"Architecture: arm64\nSource: fixture\n\n"
            ),
            "app/log4j-core-2.14.1.jar": jar.getvalue(),
        }.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            layer.addfile(info, io.BytesIO(data))
    layer = store(tar.getvalue(), "application/vnd.oci.image.layer.v1.tar")
    config = {
        "os": "linux",
        "architecture": "arm64",
        "rootfs": {"type": "layers", "diff_ids": [layer["digest"]]},
    }
    manifest = {
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "layers": [layer],
        "config": store(json.dumps(config).encode(), "application/vnd.oci.image.config.v1+json"),
    }
    raw = json.dumps(manifest).encode()
    descriptor = store(raw, OCI_MANIFEST)
    (path / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [descriptor]}))
    (path / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    digest = descriptor["digest"]
    reference = AuthorizedReference(
        project_id="test", registry="registry.example", repository="test/image", digest=digest
    )
    resolved = ResolvedImage(
        reference=reference,
        manifest_digest=digest,
        platform=None,
        manifest=validate_image_manifest(raw, digest),
    )
    return verify_local_layout(path, resolved)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux Landlock/seccomp runtime required")
async def test_live_linux_engines_use_readonly_test_release():
    filename = os.getenv("SUPPLY_CHAIN_TEST_SETTINGS")
    if not filename:
        pytest.skip("set SUPPLY_CHAIN_TEST_SETTINGS to a dedicated immutable test release")
    settings = worker.WorkerSettings.model_validate_json(
        await asyncio.to_thread(Path(filename).read_bytes)
    )
    fixture = _FIXTURES
    authfile = Path(os.environ["SUPPLY_CHAIN_TEST_AUTHFILE"])
    analyzer = await worker.prepare_image_worker(settings, authfile, ())
    with TemporaryDirectory(dir=settings.workspace) as work:
        image = await asyncio.to_thread(_test_image, Path(work))
        report = await analyzer._scanner.scan(image)
    assert isinstance(report, ScanReport) and report.outcome == "completed"
    assert any("log4j-core" in item.package_name for item in report.findings)
    bundle = analyzer._scanner._runner.bundle
    fs, _ = await worker._scanner(settings, bundle, "fs", authfile)
    sbom, _ = await worker._scanner(settings, bundle, "sbom", authfile)
    scanner = TrivyLockfileScanner(
        fs,
        TrivyFsSettings(
            executable=fs.binary,
            cache_dir=fs.cache,
            staging_root=settings.workspace,
            limits=settings.limits,
        ),
    )
    root = fixture / "lockfiles/inputs/nested"
    result = await scanner.scan(root, (Path("package-lock.json"),))
    assert isinstance(result, ScanReport) and result.outcome == "completed"
    documents = GrypeSbomScanner(
        sbom,
        GrypeSettings(
            executable=sbom.binary,
            db_dir=sbom.cache,
            staging_root=settings.workspace,
            limits=settings.limits,
        ),
    )
    report = await documents.scan(fixture / "sbom/cyclonedx.json", media_type=CYCLONEDX)
    assert isinstance(report, ScanReport) and report.outcome == "completed"


@pytest.mark.skipif(sys.platform != "linux", reason="requires Linux Landlock ABI 3 and seccomp")
async def test_kernel_denies_network_and_authfile_and_confines_writes(tmp_path, runner):
    cc = shutil.which("cc")
    if cc is None or not await asyncio.to_thread(Path("/usr/include/seccomp.h").is_file):
        pytest.skip("install the C toolchain and libseccomp headers for the kernel test")
    cwd = runner.workspace / "input"
    runner.cache.mkdir(parents=True)
    (runner.cache / "db").write_bytes(b"fixture")
    runner.forbidden_file.write_bytes(b"test credential")
    code = tmp_path / "probe.c"
    code.write_text("""
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 5) return 1;
    if (open(argv[1], O_RDONLY) >= 0 || errno != EACCES) return 2;
    if (socket(AF_INET, SOCK_STREAM, 0) >= 0 || errno != EPERM) return 3;
    if (open(argv[2], O_RDONLY) < 0 || open(argv[2], O_WRONLY) >= 0) return 4;
    if (open(argv[3], O_CREAT|O_WRONLY, 0600) >= 0) return 5;
    return open(argv[4], O_CREAT|O_WRONLY, 0600) < 0;
}
""")
    limits = cli.CliLimits(timeout_seconds=30)
    for args in [
        (str(RUNTIME / "offline.c"), "-lseccomp", "-o", str(runner.launcher)),
        ("-static", str(code), "-o", str(runner.binary)),
    ]:
        build = await cli.run_cli(
            (cc, *args), cwd=tmp_path, env={"PATH": os.defpath}, limits=limits
        )
        assert build.exit_code == 0
    args = (
        str(runner.launcher),
        str(runner.scratch_root),
        str(runner.cache),
        str(RUNTIME / "trivy.yaml"),
        str(runner.forbidden_file),
        "4096",
        str(runner.binary),
        str(runner.forbidden_file),
        str(runner.cache / "db"),
        str(cwd / "output"),
        str(runner.scratch_root / "output"),
    )
    result = await cli.run_cli(args, cwd=cwd, env={}, limits=limits)
    assert result.exit_code == 0 and (runner.scratch_root / "output").is_file()
    # Positive control: an exposed canary must make the launcher refuse exec.
    exposed = (*args[:4], str(runner.cache / "db"), *args[5:])
    assert (await cli.run_cli(exposed, cwd=cwd, env={}, limits=limits)).exit_code == 125


async def test_pool_readiness_pins_provenance_and_rejects_failed_probe(
    runner, tmp_path, monkeypatch
):
    binaries = tmp_path / "bin"
    binaries.mkdir()
    runner.bundle.root.mkdir()
    runner.launcher.write_bytes(b"trusted launcher")
    authfile = tmp_path / "auth" / "auth.json"
    authfile.parent.mkdir()
    authfile.touch(mode=0o600)
    settings = worker.WorkerSettings(
        workspace=runner.workspace,
        scratch_root=runner.scratch_root,
        max_scratch_bytes=2**60,
        binary_dir=binaries,
        launcher=runner.launcher,
        launcher_sha256=hashlib.sha256(b"trusted launcher").hexdigest(),
        database_root=runner.bundle.root,
        database_manifest_sha256=runner.bundle.sha256,
        max_age=runner.max_age,
        limits=_LIMITS,
    )
    entries = runner.bundle.manifest.databases
    java = entries[0].model_copy(update={"name": "trivy-java", "schema_version": 1})
    bundle = replace(
        runner.bundle, manifest=DatabaseManifest(format_version=1, databases=(*entries, java))
    )
    checked = []
    monkeypatch.setattr(worker, "_readonly", lambda path: None)
    monkeypatch.setattr(worker, "load_database_bundle", lambda path, digest: bundle)
    monkeypatch.setattr(
        worker, "validate_database_bundle", lambda b, required, age: checked.append(required)
    )
    monkeypatch.setattr(
        worker,
        "_tool",
        lambda s, name: worker.ComponentVersion(
            name=name, kind="tool", version=releases()[name].version, sha256="a" * 64
        ),
    )
    versions = {
        "skopeo": b"skopeo version 1.25.2",
        "trivy": b"Version: 0.77.0",
        "grype": b"grype 0.122.1",
    }

    async def probe(argv, *, cwd, env, limits):
        assert argv[-1] == "--version"
        tool = Path(argv[-2]).name
        if tool == "skopeo":
            assert len(argv) == 2 and env == {}
        else:
            assert argv[0] == str(settings.launcher)
            assert argv[4] == str(
                authfile if "trivy-java" in checked[-1] else RUNTIME / "releases.json"
            )
        return cli.CliResult(0, versions[tool], b"")

    monkeypatch.setattr(cli, "run_cli", probe)
    fs, sbom = await worker.prepare_dependencies_worker(settings, worker.WorkspaceLimits())
    image = await worker.prepare_image_worker(settings, authfile, ())
    assert checked == [("trivy-vuln", "grype"), ("trivy-vuln", "trivy-java")]
    for adapter, names in [
        (fs, {"trivy-vuln"}),
        (sbom, {"grype"}),
        (image, {"trivy-vuln", "trivy-java"}),
    ]:
        assert {c.name for c in adapter._provenance if c.kind == "database"} == names
    versions["trivy"] = b"private"
    with pytest.raises(worker.ReadinessError, match=r"^scanner_probe_failed$"):
        await worker.prepare_image_worker(settings, authfile, ())
    runner.launcher.write_bytes(b"substituted")
    with pytest.raises(worker.ReadinessError, match=r"^launcher_checksum_invalid$"):
        await worker.prepare_dependencies_worker(settings, worker.WorkspaceLimits())
