"""Readiness and composition for the dependencies and image worker pools."""

import asyncio
import os
import platform
import stat
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field
from supply_chain_analyzer.application.ports.scanning import CliLimits
from supply_chain_analyzer.databases import (
    FILES,
    Database,
    DatabaseBundle,
    DatabaseError,
    load_database_bundle,
    sha256_file,
    validate_database_bundle,
)
from supply_chain_analyzer.grype import GrypeSbomScanner, GrypeSettings
from supply_chain_analyzer.models import ScannerFailure
from supply_chain_analyzer.oci_manifest import ManifestLimits
from supply_chain_analyzer.registry import RegistryGrant
from supply_chain_analyzer.runtime_files import RUNTIME, releases
from supply_chain_analyzer.skopeo import SkopeoImageFetcher, SkopeoSettings
from supply_chain_analyzer.trivy_fs import TrivyFsSettings, TrivyLockfileScanner
from supply_chain_analyzer.trivy_image import TrivyImageScanner, TrivyImageSettings

from agenticsec.config import SupplyChainImageTransferLimits
from agenticsec.infrastructure.analyzers import cli
from agenticsec.infrastructure.analyzers.supply_chain import (
    LockfileAnalyzer,
    OciImageAnalyzer,
    SubmittedSbomAnalyzer,
)
from agenticsec.infrastructure.analyzers.supply_chain_cli import (
    REQUIRED,
    Mode,
    SupplyChainCliRunner,
)
from agenticsec.infrastructure.analyzers.workspace import WorkspaceLimits
from agenticsec.project_runs.results import ComponentVersion

type Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
_PROBE = CliLimits(timeout_seconds=15, max_stdout_bytes=8192, max_stderr_bytes=8192)
_DEFAULT_IMAGE_TRANSFER_LIMITS = SupplyChainImageTransferLimits()


class WorkerSettings(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True, extra="forbid", hide_input_in_errors=True)
    workspace: Path
    scratch_root: Path
    max_scratch_bytes: int = Field(gt=0)
    binary_dir: Path
    launcher: Path
    launcher_sha256: Digest
    database_root: Path
    database_manifest_sha256: Digest
    max_age: timedelta = Field(gt=timedelta(0), le=timedelta(days=5))
    limits: CliLimits


class ReadinessError(RuntimeError):
    """Safe startup failure."""


def _readonly(path: Path) -> None:
    if path.resolve(strict=True) != path or not os.statvfs(path).f_flag & os.ST_RDONLY:
        raise ReadinessError("immutable_mount_required")


def _separate(*paths: Path) -> None:
    for index, path in enumerate(paths):
        if not path.is_absolute() or path.resolve(strict=True) != path:
            raise ReadinessError("worker_path_invalid")
        if any(path.is_relative_to(p) or p.is_relative_to(path) for p in paths[:index]):
            raise ReadinessError("worker_mount_overlap")


def _prepare(
    settings: WorkerSettings,
    required: tuple[Database, ...],
    runtime_files: tuple[str, ...],
    authfile: Path | None = None,
) -> DatabaseBundle:
    try:
        if any(not (RUNTIME / name).is_file() for name in ("releases.json", *runtime_files)):
            raise ReadinessError("worker_runtime_unavailable")
        protected = () if authfile is None else (authfile.parent,)
        _separate(
            settings.workspace,
            settings.scratch_root,
            settings.database_root,
            RUNTIME,
            settings.binary_dir,
            *protected,
        )
        if authfile is not None:
            _readonly(authfile)
            if not authfile.is_file() or authfile.stat().st_mode & 0o077:
                raise ReadinessError("authfile_permissions_invalid")
            with authfile.open("rb"):
                pass
        for path in (settings.workspace, settings.scratch_root):
            if path.stat().st_mode & 0o077:
                raise ReadinessError("private_workspace_required")
            with TemporaryDirectory(dir=path) as job:
                (Path(job) / "probe").write_bytes(b"")
        volume = os.statvfs(settings.scratch_root)
        if volume.f_blocks * volume.f_frsize > settings.max_scratch_bytes:
            raise ReadinessError("scratch_quota_required")
        for path in (settings.launcher, settings.database_root, RUNTIME, *RUNTIME.rglob("*")):
            _readonly(path)
        if (
            sha256_file(settings.launcher.parent, Path(settings.launcher.name))
            != settings.launcher_sha256
        ):
            raise ReadinessError("launcher_checksum_invalid")
        bundle = load_database_bundle(settings.database_root, settings.database_manifest_sha256)
        _readonly(bundle.root / "bundle.json")
        for entry in bundle.manifest.databases:
            for file in FILES[entry.name][:2]:
                path = bundle.root / file
                _readonly(path)
                _readonly(path.parent)
                _readonly(path.parent.parent)
        validate_database_bundle(bundle, required, settings.max_age)
    except DatabaseError as exc:
        raise ReadinessError(str(exc)) from None
    except ValueError, OSError:
        raise ReadinessError("worker_runtime_unavailable") from None
    return bundle


def _tool(settings: WorkerSettings, name: Literal["trivy", "grype", "skopeo"]) -> ComponentVersion:
    machine = {"aarch64": "arm64", "x86_64": "amd64"}.get(platform.machine())
    if platform.system() != "Linux" or machine is None:
        raise ReadinessError("unsupported_worker_platform")
    try:
        release = releases()[name]
        expected = release.artifacts[
            "linux/amd64" if machine == "amd64" else "linux/arm64"
        ].binary_sha256
        path = settings.binary_dir / name
        _readonly(path)
        if not stat.S_ISREG(path.stat().st_mode) or not os.access(path, os.X_OK):
            raise ReadinessError("tool_unavailable")
        digest = sha256_file(settings.binary_dir, Path(name))
        if digest != expected:
            raise ReadinessError("tool_checksum_invalid")
        return ComponentVersion(kind="tool", name=name, version=release.version, sha256=digest)
    except ValueError, OSError, KeyError, TypeError:
        raise ReadinessError("tool_unavailable") from None


async def _scanner(
    settings: WorkerSettings,
    bundle: DatabaseBundle,
    mode: Mode,
    forbidden: Path,
) -> tuple[SupplyChainCliRunner, tuple[ComponentVersion, ...]]:
    name = "grype" if mode == "sbom" else "trivy"
    tool = await asyncio.to_thread(_tool, settings, name)
    runner = SupplyChainCliRunner(
        mode,
        settings.binary_dir / name,
        settings.launcher,
        settings.workspace,
        settings.scratch_root,
        forbidden,
        bundle,
        settings.max_age,
    )
    output = await runner.probe(_PROBE)
    expected = f"grype {tool.version}" if name == "grype" else f"Version: {tool.version}"
    if (
        isinstance(output, ScannerFailure)
        or output.exit_code
        or expected.encode() not in output.stdout.splitlines()
    ):
        raise ReadinessError("scanner_probe_failed")
    databases = tuple(
        ComponentVersion(
            kind="database",
            name=entry.name,
            version=entry.built_at.isoformat(),
            sha256=entry.database_sha256,
        )
        for entry in (bundle.entry(name) for name in REQUIRED[mode])
    )
    return runner, (tool, *databases)


async def prepare_dependencies_worker(
    settings: WorkerSettings,
    workspace_limits: WorkspaceLimits,
) -> tuple[LockfileAnalyzer, SubmittedSbomAnalyzer]:
    bundle = await asyncio.to_thread(
        _prepare, settings, REQUIRED["fs"] + REQUIRED["sbom"], ("trivy.yaml", "grype.json")
    )
    denied = RUNTIME / "releases.json"
    fs, fs_versions = await _scanner(settings, bundle, "fs", denied)
    sbom, sbom_versions = await _scanner(settings, bundle, "sbom", denied)
    lockfiles = TrivyLockfileScanner(
        fs,
        TrivyFsSettings(
            executable=fs.binary,
            cache_dir=fs.cache,
            staging_root=settings.workspace,
            limits=settings.limits,
        ),
    )
    documents = GrypeSbomScanner(
        sbom,
        GrypeSettings(
            executable=sbom.binary,
            db_dir=sbom.cache,
            staging_root=settings.workspace,
            limits=settings.limits,
        ),
    )
    return (
        LockfileAnalyzer(
            lockfiles,
            staging_root=settings.workspace,
            limits=workspace_limits,
            provenance=fs_versions,
        ),
        SubmittedSbomAnalyzer(documents, staging_root=settings.workspace, provenance=sbom_versions),
    )


async def prepare_image_worker(
    settings: WorkerSettings,
    authfile: Path,
    grants: tuple[RegistryGrant, ...],
    *,
    transfer_limits: SupplyChainImageTransferLimits = _DEFAULT_IMAGE_TRANSFER_LIMITS,
) -> OciImageAnalyzer:
    bundle = await asyncio.to_thread(
        _prepare,
        settings,
        REQUIRED["image"],
        ("trivy.yaml", "policy.json", "registries.conf", "registries.d/default.yaml"),
        authfile,
    )
    skopeo = await asyncio.to_thread(_tool, settings, "skopeo")
    executable = settings.binary_dir / "skopeo"
    try:
        output = await cli.run_cli(
            (str(executable), "--version"),
            cwd=settings.workspace,
            env={},
            limits=cli.CliLimits(**_PROBE.model_dump()),
        )
    except OSError, cli.CliTimeoutError, cli.CliOutputLimitError:
        raise ReadinessError("skopeo_probe_failed") from None
    if output.exit_code or output.stdout.strip() != f"skopeo version {skopeo.version}".encode():
        raise ReadinessError("skopeo_probe_failed")
    runner, versions = await _scanner(settings, bundle, "image", authfile)
    fetcher = SkopeoImageFetcher(
        SkopeoSettings(
            executable=executable,
            policy=RUNTIME / "policy.json",
            registries_conf=RUNTIME / "registries.conf",
            registries_dir=RUNTIME / "registries.d",
            authfile=authfile,
            staging_root=settings.workspace,
            limits=CliLimits(
                timeout_seconds=transfer_limits.download_timeout_seconds
                or settings.limits.timeout_seconds,
                max_stdout_bytes=settings.limits.max_stdout_bytes,
                max_stderr_bytes=settings.limits.max_stderr_bytes,
            ),
            manifest_limits=ManifestLimits(
                max_metadata_bytes=transfer_limits.max_metadata_bytes,
                max_descriptors=transfer_limits.max_descriptors,
                max_layer_bytes=transfer_limits.max_layer_bytes,
                max_total_layer_bytes=transfer_limits.max_total_layer_bytes,
            ),
            max_workspace_bytes=transfer_limits.max_workspace_bytes,
        ),
        grants,
    )
    scanner = TrivyImageScanner(
        runner,
        TrivyImageSettings(
            executable=runner.binary,
            cache_dir=runner.cache,
            limits=settings.limits,
        ),
    )
    return OciImageAnalyzer(fetcher, scanner, provenance=(*versions, skopeo))
