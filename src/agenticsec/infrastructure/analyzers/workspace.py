import asyncio
import os
from collections.abc import AsyncIterator, Callable, Collection
from contextlib import ExitStack, asynccontextmanager
from dataclasses import dataclass
from functools import partial
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from pydantic import BaseModel, ConfigDict, Field

from agenticsec.application.ports.project_scan import VerifiedSnapshot
from agenticsec.project_inputs.models import (
    MAX_BLOB_BYTES,
    MAX_FILES,
    MAX_SNAPSHOT_BYTES,
    Manifest,
    SbomRef,
    SourceFileRef,
    relative_path,
)
from agenticsec.project_inputs.store import SnapshotIntegrityError
from agenticsec.project_runs.targets import SourceTreeTarget


class WorkspaceLimits(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    max_files: int = Field(default=MAX_FILES, ge=0, le=MAX_FILES)
    max_file_bytes: int = Field(default=MAX_BLOB_BYTES, ge=0, le=MAX_BLOB_BYTES)
    max_total_bytes: int = Field(default=MAX_SNAPSHOT_BYTES, ge=0, le=MAX_SNAPSHOT_BYTES)


@dataclass(frozen=True)
class MaterializedSourceTree:
    """Each project-relative path can be opened relative to root."""

    root: Path
    paths: tuple[str, ...]

    async def read_contents(self) -> dict[str, bytes]:
        def read() -> dict[str, bytes]:
            return {path: (self.root / path).read_bytes() for path in self.paths}

        return await run_workspace_io(read)


class WorkspaceError(ValueError):
    """The selected source files cannot be materialized as requested."""


def _select_files(
    manifest: Manifest,
    target: SourceTreeTarget,
    limits: WorkspaceLimits,
    selected_paths: Collection[str] | None,
) -> tuple[SourceFileRef, ...]:
    prefix = "" if target.root is None else relative_path(target.root) + "/"
    if isinstance(selected_paths, str):
        raise WorkspaceError("expected_path_collection")
    selected = None if selected_paths is None else {relative_path(p) for p in selected_paths}
    files = tuple(
        file
        for file in manifest.files
        if relative_path(file.path).startswith(prefix)
        and (selected is None or file.path in selected)
    )
    if selected is not None and len(files) != len(selected):
        raise WorkspaceError("path_not_in_target")
    if len(files) > limits.max_files:
        raise WorkspaceError("too_many_files")
    if any(file.blob.size > limits.max_file_bytes for file in files):
        raise WorkspaceError("file_too_large")
    if sum(file.blob.size for file in files) > limits.max_total_bytes:
        raise WorkspaceError("workspace_too_large")
    return files


def _write_file(root: Path, file: SourceFileRef, data: bytes) -> None:
    if len(data) != file.blob.size or sha256(data).hexdigest() != file.blob.sha256:
        raise SnapshotIntegrityError("blob_integrity_mismatch")
    dest = root / file.path
    parent = root
    try:
        for component in Path(file.path).parts[:-1]:
            parent /= component
            parent.mkdir(mode=0o700, exist_ok=True)
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError, NotADirectoryError, IsADirectoryError:
        raise WorkspaceError("workspace_path_conflict") from None
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


async def run_workspace_io[T](operation: Callable[[], T]) -> T:
    worker = asyncio.create_task(asyncio.to_thread(operation))
    try:
        return await asyncio.shield(worker)
    except asyncio.CancelledError:
        # The thread can still own a path in the tree, even after repeated cancellation.
        while not worker.done():
            try:
                await asyncio.wait((worker,))
            except asyncio.CancelledError:
                continue
        if not worker.cancelled():
            worker.exception()
        raise


@asynccontextmanager
async def temporary_workspace(staging_root: Path) -> AsyncIterator[Path]:
    """Own a private directory through cancellation of creation, use and cleanup."""
    cleanup = ExitStack()

    def create_root() -> Path:
        return Path(cleanup.enter_context(TemporaryDirectory(dir=staging_root)))

    try:
        yield await run_workspace_io(create_root)
    finally:
        await run_workspace_io(cleanup.close)


@asynccontextmanager
async def materialize_source_tree(
    snapshot: VerifiedSnapshot,
    target: SourceTreeTarget,
    *,
    staging_root: Path,
    limits: WorkspaceLimits,
    selected_paths: Collection[str] | None = None,
) -> AsyncIterator[MaterializedSourceTree]:
    """Create a private project-relative tree under an existing staging directory."""
    files = _select_files(snapshot.manifest, target, limits, selected_paths)
    async with temporary_workspace(staging_root) as root:
        for file in files:
            data = await snapshot.read_blob(file.blob)
            await run_workspace_io(partial(_write_file, root, file, data))
            del data
        yield MaterializedSourceTree(root, tuple(file.path for file in files))


@asynccontextmanager
async def materialize_sbom(
    snapshot: VerifiedSnapshot, ref: SbomRef, *, staging_root: Path
) -> AsyncIterator[Path]:
    file = SourceFileRef(path="sbom.json", blob=ref.blob)
    async with temporary_workspace(staging_root) as root:
        data = await snapshot.read_blob(ref.blob)
        await run_workspace_io(partial(_write_file, root, file, data))
        del data
        yield root / file.path
