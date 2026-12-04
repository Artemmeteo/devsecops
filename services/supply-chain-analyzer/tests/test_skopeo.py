import asyncio
import errno
import platform
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from oci_samples import (
    ARM,
    GRANT,
    LAYERS,
    blob_path,
    descriptor,
    digest,
    encode,
    manifest,
    write_layout,
)

from supply_chain_analyzer.application.ports.scanning import (
    CliLimits,
    CliResult,
    CopyImage,
    InspectManifest,
)
from supply_chain_analyzer.oci_manifest import DOCKER_MANIFEST, OCI_INDEX, OCI_MANIFEST
from supply_chain_analyzer.registry import RegistryImageRequest
from supply_chain_analyzer.skopeo import (
    ImageFetchError,
    SkopeoImageFetcher,
    SkopeoSettings,
)


def settings(path: Path, quota: int = 1024**2) -> SkopeoSettings:
    return SkopeoSettings(
        executable=Path("/worker/bin/skopeo"),
        policy=Path("/worker/policy.json"),
        registries_conf=Path("/worker/registries.conf"),
        registries_dir=Path("/worker/registries.d"),
        authfile=Path("/worker/auth.json"),
        staging_root=path,
        limits=CliLimits(timeout_seconds=10, max_stdout_bytes=65536, max_stderr_bytes=4096),
        max_workspace_bytes=quota,
    )


class Registry:
    def __init__(self, media: str = OCI_MANIFEST) -> None:
        self.child = manifest(media)
        selected = descriptor(media, self.child) | {"platform": ARM.model_dump()}
        alternate = descriptor(media, b"unselected") | {
            "platform": {"os": "linux", "architecture": "amd64"}
        }
        self.root = encode(
            {"schemaVersion": 2, "mediaType": OCI_INDEX, "manifests": [alternate, selected]}
        )
        self.request = RegistryImageRequest(
            project_id="p", reference=f"registry.example/team/app@{digest(self.root)}", platform=ARM
        )
        self.calls: list[InspectManifest | CopyImage] = []
        self.remaining: list[float] = []

    async def run_skopeo(
        self, operation: InspectManifest | CopyImage, *, cwd: Path, limits: CliLimits
    ) -> CliResult:
        self.calls.append(operation)
        self.remaining.append(limits.timeout_seconds)
        if isinstance(operation, InspectManifest):
            raw = {digest(self.root): self.root, digest(self.child): self.child}[
                operation.reference.digest
            ]
        else:
            assert operation.image.manifest_digest == digest(self.child)
            write_layout(cwd / "layout", manifest())
            raw = b""
        return CliResult(stdout=raw, stderr=b"", exit_code=0)


async def acquire(fetcher: SkopeoImageFetcher, request: RegistryImageRequest) -> None:
    async with fetcher.fetch(request):
        pass


@pytest.mark.parametrize("media", [OCI_MANIFEST, DOCKER_MANIFEST])
def test_network_runner_pulls_selected_arm64_by_digest_on_amd64(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, media: str
) -> None:
    monkeypatch.setattr(platform, "machine", lambda: "x86_64")
    monkeypatch.setenv("REGISTRY_AUTH_FILE", "/untrusted")
    monkeypatch.setenv("HTTPS_PROXY", "http://untrusted.invalid")
    remote = Registry(media)
    cfg = settings(tmp_path)
    commands: list[tuple[str, ...]] = []
    real_exec = asyncio.create_subprocess_exec

    async def fake_exec(
        *argv: str,
        cwd: Path,
        env: dict[str, str],
        stdin: int,
        stdout: int,
        stderr: int,
        start_new_session: bool,
    ) -> asyncio.subprocess.Process:
        commands.append(argv)
        assert not env.keys() & {"REGISTRY_AUTH_FILE", "HTTPS_PROXY"}
        assert start_new_session and (await asyncio.to_thread(cwd.stat)).st_mode & 0o777 == 0o700
        assert argv[0] == str(cfg.executable)
        assert argv[argv.index("--policy") + 1] == str(cfg.policy)
        assert argv[argv.index("--registries-conf") + 1] == str(cfg.registries_conf)
        assert argv[argv.index("--registries.d") + 1] == str(cfg.registries_dir)
        expected = f"docker://registry.example/team/app@{digest(remote.child)}"
        if "inspect" in argv:
            assert "--raw" in argv and "--tls-verify=true" in argv
            assert argv[argv.index("--authfile") + 1] == str(cfg.authfile)
            by_source = {
                f"docker://registry.example/team/app@{digest(remote.root)}": remote.root,
                expected: remote.child,
            }
            payload = by_source[argv[-1]]
            response = cwd / "fixture-response"
            response.write_bytes(payload)
            command = ("/bin/cat", str(response))
        else:
            assert argv[-2:] == (expected, "oci:layout:verified")
            assert "--format=oci" in argv and "--src-tls-verify=true" in argv
            assert argv[argv.index("--src-authfile") + 1] == str(cfg.authfile)
            assert ("--preserve-digests" in argv) == (media == OCI_MANIFEST)
            write_layout(cwd / "layout", manifest())
            command = ("/bin/cat", "/dev/null")
        return await real_exec(
            *command,
            cwd=cwd,
            env=env,
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
            start_new_session=True,
        )

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    async def consume() -> None:
        async with SkopeoImageFetcher(cfg, [GRANT]).fetch(remote.request) as layout:
            assert layout.platform == ARM and layout.path.is_dir()
            assert layout.upstream_digest == digest(remote.child)
            assert layout.local_digest == digest(manifest())
        assert not layout.path.exists()

    asyncio.run(consume())
    assert len(commands) == 3
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    ("exit_code", "error", "reason"),
    [
        (1, None, "registry_cli_exit"),
        (2, None, "registry_cli_exit"),
        (0, OSError("private"), "cli_unavailable"),
        (0, OSError(errno.ENOSPC, "private"), "layout_quota"),
        (0, TimeoutError("private"), "cli_timeout"),
    ],
)
def test_cli_failures_are_safe_and_generic_exits_are_permanent(
    tmp_path: Path, exit_code: int, error: OSError | None, reason: str
) -> None:
    remote = Registry()
    remote.run_skopeo = AsyncMock(
        side_effect=error,
        return_value=CliResult(exit_code=exit_code, stdout=b"private", stderr=b"private"),
    )
    with pytest.raises(ImageFetchError) as exc:
        asyncio.run(
            acquire(SkopeoImageFetcher(settings(tmp_path), [GRANT], remote), remote.request)
        )
    assert exc.value.code == reason and "private" not in repr(exc.value)
    assert exc.value.category == ("temporary" if reason == "cli_timeout" else "permanent")
    assert exc.value.__context__ is None and not list(tmp_path.iterdir())


def test_over_budget_blobs_and_denied_project_do_not_copy(tmp_path: Path) -> None:
    remote = Registry()
    cfg = settings(tmp_path, quota=2)
    with pytest.raises(ImageFetchError, match="reference_denied"):
        asyncio.run(acquire(SkopeoImageFetcher(cfg, [], remote), remote.request))
    assert not remote.calls
    with pytest.raises(ImageFetchError, match="layout_quota"):
        asyncio.run(acquire(SkopeoImageFetcher(cfg, [GRANT], remote), remote.request))
    assert all(isinstance(call, InspectManifest) for call in remote.calls)
    assert len(remote.calls) == 2 and not list(tmp_path.iterdir())


def test_manifest_reads_and_copy_share_one_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    remote = Registry()
    cfg = settings(tmp_path)

    async def scenario() -> None:
        loop = asyncio.get_running_loop()
        real_clock = loop.time
        elapsed = 0.0
        monkeypatch.setattr(loop, "time", lambda: real_clock() + elapsed)
        original = remote.run_skopeo

        async def delayed(
            operation: InspectManifest | CopyImage, *, cwd: Path, limits: CliLimits
        ) -> CliResult:
            nonlocal elapsed
            result = await original(operation, cwd=cwd, limits=limits)
            elapsed += 4.0
            if isinstance(operation, CopyImage):
                await asyncio.Event().wait()
            return result

        monkeypatch.setattr(remote, "run_skopeo", delayed)
        with pytest.raises(ImageFetchError, match="cli_timeout"):
            await acquire(SkopeoImageFetcher(cfg, [GRANT], remote), remote.request)

    asyncio.run(scenario())
    assert len(remote.remaining) == 3
    assert all(
        upper - 1 < actual <= upper
        for actual, upper in zip(remote.remaining, [10, 6, 2], strict=True)
    )
    assert not list(tmp_path.iterdir())


def test_cancellation_removes_partial_workspace_after_process_exits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    remote = Registry()
    started = asyncio.Event()
    real_exec = asyncio.create_subprocess_exec
    processes: list[asyncio.subprocess.Process] = []

    async def hanging_copy(
        *argv: str,
        cwd: Path,
        env: dict[str, str],
        stdin: int,
        stdout: int,
        stderr: int,
        start_new_session: bool,
    ) -> asyncio.subprocess.Process:
        if "copy" in argv:
            (cwd / "partial-layer").write_bytes(b"partial")
            command = ("/bin/sleep", "60")
        else:
            response = cwd / "raw"
            response.write_bytes(
                remote.root if argv[-1].endswith(digest(remote.root)) else remote.child
            )
            command = ("/bin/cat", str(response))
        proc = await real_exec(
            *command,
            cwd=cwd,
            env=env,
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
            start_new_session=start_new_session,
        )
        processes.append(proc)
        if "copy" in argv:
            started.set()
        return proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", hanging_copy)

    async def cancel() -> None:
        job = asyncio.create_task(
            acquire(SkopeoImageFetcher(settings(tmp_path), [GRANT]), remote.request)
        )
        async with asyncio.timeout(5):
            await started.wait()
            job.cancel()
            with pytest.raises(asyncio.CancelledError):
                await job

    asyncio.run(cancel())
    assert len(processes) == 3 and all(p.returncode is not None for p in processes)
    assert not list(tmp_path.iterdir())


def test_consumer_never_receives_corrupt_layout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    remote = Registry()
    original = remote.run_skopeo

    async def corrupt(
        operation: InspectManifest | CopyImage, *, cwd: Path, limits: CliLimits
    ) -> CliResult:
        result = await original(operation, cwd=cwd, limits=limits)
        if isinstance(operation, CopyImage):
            blob_path(cwd / "layout", LAYERS[0]).write_bytes(b"damaged")
        return result

    monkeypatch.setattr(remote, "run_skopeo", corrupt)

    async def consume() -> None:
        async with SkopeoImageFetcher(settings(tmp_path), [GRANT], remote).fetch(remote.request):
            pytest.fail("unverified_handoff")

    with pytest.raises(ImageFetchError, match="blob_size_mismatch"):
        asyncio.run(consume())
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("reason", ["layout_quota", "cli_output_limit"])
def test_runner_reaps_process_on_workspace_or_output_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reason: str
) -> None:
    real_exec = asyncio.create_subprocess_exec
    config = settings(tmp_path, quota=512)
    observed: list[asyncio.subprocess.Process] = []

    async def oversized(
        *argv: str,
        cwd: Path,
        env: dict[str, str],
        stdin: int,
        stdout: int,
        stderr: int,
        start_new_session: bool,
    ) -> asyncio.subprocess.Process:
        if reason == "layout_quota":
            (cwd / "partial-layer").write_bytes(b"x" * 513)
            cmd = ("/bin/sleep", "60")
        else:
            cmd = ("/usr/bin/yes", "private-output")
        proc = await real_exec(
            *cmd,
            cwd=cwd,
            env=env,
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
            start_new_session=start_new_session,
        )
        observed.append(proc)
        return proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", oversized)
    with pytest.raises(ImageFetchError) as exc:
        asyncio.run(acquire(SkopeoImageFetcher(config, [GRANT]), Registry().request))
    assert exc.value.code == reason and exc.value.category == "permanent"
    assert exc.value.__context__ is None and "private-output" not in repr(exc.value)
    assert len(observed) == 1 and observed[0].returncode is not None
    assert not list(tmp_path.iterdir())


def test_conflicting_upstream_fields_fail_before_copy(tmp_path: Path) -> None:
    remote = Registry()
    remote.child = remote.child.replace(b'"layers":', b'"Layers":[],"layers":')
    remote.root = remote.child
    request = RegistryImageRequest(
        project_id="p", reference=f"registry.example/team/app@{digest(remote.root)}"
    )
    with pytest.raises(ImageFetchError, match="ambiguous_manifest_field"):
        asyncio.run(acquire(SkopeoImageFetcher(settings(tmp_path), [GRANT], remote), request))
    assert len(remote.calls) == 1 and isinstance(remote.calls[0], InspectManifest)
    assert not list(tmp_path.iterdir())
