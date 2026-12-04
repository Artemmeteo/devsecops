"""Registry-only Skopeo transport and scoped handoff of a verified OCI layout."""

import asyncio
import errno
import os
import signal
import stat
from collections.abc import AsyncGenerator, Collection, Generator
from contextlib import asynccontextmanager, contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from pydantic import Field, field_validator

from supply_chain_analyzer.application.ports.scanning import (
    CliLimits,
    CliResult,
    CopyImage,
    InspectManifest,
    SkopeoRunner,
)
from supply_chain_analyzer.models import _Model
from supply_chain_analyzer.oci_layout import LayoutError, VerifiedLayout, verify_local_layout
from supply_chain_analyzer.oci_manifest import (
    DEFAULT_LIMITS,
    OCI_MANIFEST,
    ManifestError,
    ManifestLimits,
    resolve_manifest,
)
from supply_chain_analyzer.registry import (
    AuthorizedReference,
    ImageFetchError,
    ManifestContent,
    RegistryError,
    RegistryGrant,
    RegistryImageRequest,
    ResolvedImage,
    Sha256,
    authorize_reference,
)


class SkopeoSettings(_Model):
    executable: Path = Field(repr=False)
    policy: Path = Field(repr=False)
    registries_conf: Path = Field(repr=False)
    registries_dir: Path = Field(repr=False)
    authfile: Path = Field(repr=False, exclude=True)
    staging_root: Path = Field(repr=False)
    limits: CliLimits
    manifest_limits: ManifestLimits = DEFAULT_LIMITS
    max_workspace_bytes: int = Field(default=5 * 1024**3, gt=0)

    @field_validator(
        "executable", "policy", "registries_conf", "registries_dir", "authfile", "staging_root"
    )
    @classmethod
    def absolute_path(cls, path: Path) -> Path:
        if not path.is_absolute() or "\0" in str(path):
            raise ValueError("absolute_path_required")
        return path


def _source(ref: AuthorizedReference, digest: Sha256) -> str:
    return f"docker://{ref.registry}/{ref.repository}@{digest}"


def _arguments(
    settings: SkopeoSettings, operation: InspectManifest | CopyImage, cwd: Path
) -> tuple[str, ...]:
    common = (
        str(settings.executable),
        "--policy",
        str(settings.policy),
        "--registries-conf",
        str(settings.registries_conf),
        "--registries.d",
        str(settings.registries_dir),
        "--tmpdir",
        str(cwd),
    )
    if isinstance(operation, InspectManifest):
        ref = operation.reference
        return (
            *common,
            "inspect",
            "--raw",
            "--tls-verify=true",
            "--authfile",
            str(settings.authfile),
            "--retry-times=0",
            _source(ref, ref.digest),
        )
    image = operation.image
    preserve = ("--preserve-digests",) if image.manifest.media_type == OCI_MANIFEST else ()
    return (
        *common,
        "copy",
        "--quiet",
        "--src-tls-verify=true",
        "--src-authfile",
        str(settings.authfile),
        "--retry-times=0",
        "--format=oci",
        "--dest-oci-accept-uncompressed-layers",
        "--image-parallel-copies=1",
        *preserve,
        _source(image.reference, image.manifest_digest),
        "oci:layout:verified",
    )


def _check_quota(root: Path, byte_limit: int, entry_limit: int) -> None:
    size = 0
    count = 0
    pending = [root]
    while pending:
        try:
            children = os.scandir(pending.pop())
        except FileNotFoundError:
            continue
        with children as entries:
            for entry in entries:
                try:
                    info = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue  # Skopeo renames temporary blobs while copying.
                count += 1
                if stat.S_ISDIR(info.st_mode):
                    pending.append(Path(entry.path))
                elif stat.S_ISREG(info.st_mode):
                    size += info.st_size
                else:
                    raise ImageFetchError("invalid_workspace")
                if size > byte_limit or count > entry_limit:
                    raise ImageFetchError("layout_quota")


async def _bounded_output(stream: asyncio.StreamReader, limit: int) -> bytes:
    data = bytearray()
    while chunk := await stream.read(min(65536, limit - len(data) + 1)):
        data.extend(chunk)
        if len(data) > limit:
            raise ImageFetchError("cli_output_limit")
    return bytes(data)


class SkopeoNetworkRunner:
    """Runs only the two typed Skopeo operations in the worker's registry egress environment."""

    def __init__(self, settings: SkopeoSettings) -> None:
        self.settings = settings

    async def run_skopeo(
        self, operation: InspectManifest | CopyImage, *, cwd: Path, limits: CliLimits
    ) -> CliResult:
        # The worker image owns system CA, containers.conf and registries.conf.d.
        env = {"HOME": str(cwd), "TMPDIR": str(cwd), "XDG_CACHE_HOME": str(cwd / ".cache")}
        proc = await asyncio.create_subprocess_exec(
            *_arguments(self.settings, operation, cwd),
            cwd=cwd,
            env=env,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        if proc.stdout is None or proc.stderr is None:
            raise RuntimeError("skopeo_pipes_unavailable")
        stdout = asyncio.create_task(_bounded_output(proc.stdout, limits.max_stdout_bytes))
        stderr = asyncio.create_task(_bounded_output(proc.stderr, limits.max_stderr_bytes))
        wait = asyncio.create_task(proc.wait())
        tasks = [stdout, stderr, wait]
        try:
            async with asyncio.timeout(limits.timeout_seconds):
                pending = set(tasks)
                while pending:
                    done, pending = await asyncio.wait(
                        pending, timeout=0.05, return_when=asyncio.FIRST_COMPLETED
                    )
                    for task in done:
                        task.result()
                    await asyncio.to_thread(
                        _check_quota,
                        cwd,
                        self.settings.max_workspace_bytes,
                        self.settings.manifest_limits.max_descriptors * 3 + 64,
                    )
        finally:
            # Descendants may still hold the pipes or the layout after the leader exits.
            with suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            for task in (stdout, stderr):
                task.cancel()
            await asyncio.gather(stdout, stderr, return_exceptions=True)
            # Drain the bounded asyncio pipe buffers so wait() can observe transport closure.
            await asyncio.gather(_discard(proc.stdout), _discard(proc.stderr), wait)
        return CliResult(exit_code=wait.result(), stdout=stdout.result(), stderr=stderr.result())


async def _discard(stream: asyncio.StreamReader) -> None:
    while await stream.read(65536):
        pass


@dataclass(frozen=True)
class _Pull:
    settings: SkopeoSettings
    runner: SkopeoRunner
    cwd: Path
    deadline: float

    async def run(self, operation: InspectManifest | CopyImage, limit: int) -> bytes:
        remaining = self.deadline - asyncio.get_running_loop().time()
        if remaining <= 0:
            raise ImageFetchError("cli_timeout", "temporary")
        limits = CliLimits(
            timeout_seconds=remaining,
            max_stdout_bytes=min(limit, self.settings.limits.max_stdout_bytes),
            max_stderr_bytes=self.settings.limits.max_stderr_bytes,
        )
        try:
            output = await self.runner.run_skopeo(operation, cwd=self.cwd, limits=limits)
        except TimeoutError:
            error = ImageFetchError("cli_timeout", "temporary")
        except OSError as exc:
            code = (
                "layout_quota" if exc.errno in {errno.ENOSPC, errno.EDQUOT} else "cli_unavailable"
            )
            error = ImageFetchError(code)
        else:
            if (
                len(output.stdout) > limits.max_stdout_bytes
                or len(output.stderr) > limits.max_stderr_bytes
            ):
                raise ImageFetchError("cli_output_limit")
            if output.exit_code != 0:
                raise ImageFetchError("registry_cli_exit")
            return output.stdout
        raise error

    async def read_manifest(
        self, target: AuthorizedReference, digest: Sha256, *, max_bytes: int
    ) -> ManifestContent:
        ref = AuthorizedReference(
            project_id=target.project_id,
            registry=target.registry,
            repository=target.repository,
            digest=digest,
        )
        return ManifestContent(raw=await self.run(InspectManifest(ref), max_bytes))


class SkopeoImageFetcher:
    def __init__(
        self,
        settings: SkopeoSettings,
        grants: Collection[RegistryGrant],
        runner: SkopeoRunner | None = None,
    ) -> None:
        self.settings = settings
        self.grants = tuple(grants)
        self.runner = runner if runner is not None else SkopeoNetworkRunner(settings)

    @contextmanager
    def _workspace(self) -> Generator[_Pull]:
        try:
            directory = TemporaryDirectory(prefix="skopeo-", dir=self.settings.staging_root)
        except OSError:
            pass
        else:
            with directory as name:
                deadline = asyncio.get_running_loop().time() + self.settings.limits.timeout_seconds
                yield _Pull(self.settings, self.runner, Path(name), deadline)
            return
        raise ImageFetchError("workspace_unavailable")

    async def read_manifest(
        self, target: AuthorizedReference, digest: Sha256, *, max_bytes: int
    ) -> ManifestContent:
        authorize_reference(
            target.project_id, f"{target.registry}/{target.repository}@{digest}", self.grants
        )
        with self._workspace() as pull:
            try:
                async with asyncio.timeout_at(pull.deadline):
                    return await pull.read_manifest(
                        target,
                        digest,
                        max_bytes=min(max_bytes, self.settings.manifest_limits.max_metadata_bytes),
                    )
            except TimeoutError:
                pass
        raise ImageFetchError("cli_timeout", "temporary")

    async def _download(self, request: RegistryImageRequest, pull: _Pull) -> ResolvedImage:
        try:
            async with asyncio.timeout_at(pull.deadline):
                image = await resolve_manifest(
                    request, self.grants, pull, limits=self.settings.manifest_limits
                )
                blobs = (image.manifest.config, *image.manifest.layers)
                if sum(b.size for b in set(blobs)) > self.settings.max_workspace_bytes:
                    raise ImageFetchError("layout_quota")
                await pull.run(CopyImage(image), self.settings.limits.max_stdout_bytes)
                return image
        except TimeoutError:
            error = ImageFetchError("cli_timeout", "temporary")
        except (ManifestError, RegistryError) as exc:
            error = ImageFetchError(str(exc))
        raise error

    @asynccontextmanager
    async def fetch(self, request: RegistryImageRequest) -> AsyncGenerator[VerifiedLayout]:
        with self._workspace() as pull:
            image = await self._download(request, pull)
            verification = asyncio.create_task(
                asyncio.to_thread(
                    verify_local_layout,
                    pull.cwd / "layout",
                    image,
                    request.platform,
                    limits=self.settings.manifest_limits,
                    max_layout_bytes=self.settings.max_workspace_bytes,
                )
            )
            try:
                layout = await asyncio.shield(verification)
            except asyncio.CancelledError:
                await asyncio.gather(verification, return_exceptions=True)
                raise
            except LayoutError as exc:
                error = ImageFetchError(str(exc))
            else:
                yield layout
                return
            raise error
