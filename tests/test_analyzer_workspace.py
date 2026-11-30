import asyncio
from hashlib import sha256
from pathlib import Path
from stat import S_IMODE
from threading import Event
from unittest.mock import AsyncMock

import pytest

from agenticsec.infrastructure.analyzers import workspace
from agenticsec.infrastructure.analyzers.workspace import (
    WorkspaceError,
    WorkspaceLimits,
    materialize_source_tree,
)
from agenticsec.project_inputs.models import BlobRef, Manifest, SourceFileRef
from agenticsec.project_inputs.store import SnapshotIntegrityError
from agenticsec.project_runs.targets import SourceTreeTarget


class FakeSnapshot:
    def __init__(self, files: dict[str, bytes]) -> None:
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


@pytest.fixture
def snapshot():
    return FakeSnapshot({"src/lib/a": b"aa", "src/z": b"z", "src-other/b": b"other"})


@pytest.mark.parametrize(
    ("root", "selection", "paths"),
    [
        ("src", None, ("src/lib/a", "src/z")),
        (None, {"src-other/b", "src/lib/a"}, ("src-other/b", "src/lib/a")),
        ("src", ["src/z"], ("src/z",)),
        (None, [], ()),
    ],
)
async def test_materializes_only_selected_project_paths(tmp_path, snapshot, root, selection, paths):
    async with materialize_source_tree(
        snapshot,
        SourceTreeTarget(root=root),
        staging_root=tmp_path,
        limits=WorkspaceLimits(),
        selected_paths=selection,
    ) as tree:
        assert tree.root.parent == tmp_path and S_IMODE(tree.root.stat().st_mode) == 0o700
        assert tree.paths == paths
        assert {str(p.relative_to(tree.root)) for p in tree.root.rglob("*") if p.is_file()} == set(
            paths
        )
        for path, ref in zip(paths, snapshot.reads, strict=True):
            file = tree.root / path
            assert file.read_bytes() == snapshot.blobs[ref.sha256]
            assert S_IMODE(file.stat().st_mode) == 0o600
            assert S_IMODE(file.parent.stat().st_mode) == 0o700
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("path", ["src/missing", "src-other/b", "src", "../src/z", "/src/z"])
async def test_invalid_selection_fails_before_read(tmp_path, snapshot, path):
    with pytest.raises(ValueError, match=r"path_not_in_target|invalid_relative_path"):
        async with materialize_source_tree(
            snapshot,
            SourceTreeTarget(root="src"),
            staging_root=tmp_path,
            limits=WorkspaceLimits(),
            selected_paths=["src/z", path],
        ):
            pytest.fail("invalid selection accepted")
    assert not snapshot.reads and not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    ("limits", "error"),
    [
        (WorkspaceLimits(max_files=1), "too_many_files"),
        (WorkspaceLimits(max_file_bytes=1), "file_too_large"),
        (WorkspaceLimits(max_total_bytes=2), "workspace_too_large"),
    ],
)
async def test_limits_reject_entire_selection_before_read(tmp_path, snapshot, limits, error):
    with pytest.raises(WorkspaceError, match=error):
        async with materialize_source_tree(
            snapshot, SourceTreeTarget(root="src"), staging_root=tmp_path, limits=limits
        ):
            pytest.fail("over-budget selection accepted")
    assert not snapshot.reads and not list(tmp_path.iterdir())


async def test_file_and_directory_conflict_cleans_up(tmp_path):
    snapshot = FakeSnapshot({"src/a": b"file", "src/a/b": b"child"})
    with pytest.raises(WorkspaceError, match="workspace_path_conflict"):
        async with materialize_source_tree(
            snapshot, SourceTreeTarget(), staging_root=tmp_path, limits=WorkspaceLimits()
        ):
            pytest.fail("file used as directory")
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("corruption", [b"?", b"longer"])
async def test_corrupt_blob_rejects_and_removes_partial_tree(tmp_path, snapshot, corruption):
    snapshot.blobs[sha256(b"z").hexdigest()] = corruption
    with pytest.raises(SnapshotIntegrityError, match="blob_integrity_mismatch"):
        async with materialize_source_tree(
            snapshot, SourceTreeTarget(root="src"), staging_root=tmp_path, limits=WorkspaceLimits()
        ):
            pytest.fail("corrupt workspace yielded")
    assert len(snapshot.reads) == 2 and not list(tmp_path.iterdir())


async def test_verified_reader_failure_propagates(tmp_path, snapshot):
    snapshot.read_blob = AsyncMock(side_effect=SnapshotIntegrityError("missing_blob"))
    with pytest.raises(SnapshotIntegrityError, match="missing_blob"):
        async with materialize_source_tree(
            snapshot, SourceTreeTarget(), staging_root=tmp_path, limits=WorkspaceLimits()
        ):
            pytest.fail("incomplete workspace yielded")
    assert not list(tmp_path.iterdir())


async def test_cancellation_joins_inflight_write_before_removing_tree(
    tmp_path, snapshot, monkeypatch
):
    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    release, written = Event(), Event()
    write_file = workspace._write_file

    def delayed_write(root: Path, file: SourceFileRef, data: bytes) -> None:
        loop.call_soon_threadsafe(started.set)
        assert release.wait(timeout=5)
        write_file(root, file, data)
        written.set()

    monkeypatch.setattr(workspace, "_write_file", delayed_write)

    async def consume():
        async with materialize_source_tree(
            snapshot, SourceTreeTarget(root="src"), staging_root=tmp_path, limits=WorkspaceLimits()
        ):
            pytest.fail("cancelled workspace yielded")

    async with asyncio.timeout(5):
        task = asyncio.create_task(consume())
        try:
            await started.wait()
            task.cancel()
            await asyncio.sleep(0)
            task.cancel()
            await asyncio.sleep(0)
            assert not task.done() and len(list(tmp_path.iterdir())) == 1
        finally:
            release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert written.is_set() and len(snapshot.reads) == 1
    assert not list(tmp_path.iterdir())
