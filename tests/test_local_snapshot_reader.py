from hashlib import sha256
from io import BytesIO
from pathlib import Path
from threading import get_ident
from typing import BinaryIO
from unittest.mock import Mock

import pytest

from agenticsec.application.ports.project_scan import SnapshotReader
from agenticsec.project_inputs import local_reader
from agenticsec.project_inputs.local_reader import LocalSnapshotReader, project_snapshot_store
from agenticsec.project_inputs.models import BlobRef, RevisionSubject, SbomBinding, SnapshotOrigin
from agenticsec.project_inputs.store import (
    SnapshotIntegrityError,
    SnapshotNotFoundError,
    SnapshotStore,
)


async def test_reader_opens_v2_snapshot_in_hashed_project_directory(tmp_path: Path) -> None:
    project_id = "../команда/demo"
    revision = "a" * 40
    source = b"print('synthetic')\n"
    sbom = b"{}"
    binding = SbomBinding(
        media_type="application/spdx+json",
        blob_sha256=sha256(sbom).hexdigest(),
        subject=RevisionSubject(revision=revision),
    )
    store = project_snapshot_store(tmp_path, project_id)
    assert store.root == tmp_path / sha256(project_id.encode("utf-8")).hexdigest()
    registration = store.register(
        project_id,
        [("app.py", BytesIO(source))],
        revision=revision,
        sboms=[(binding.media_type, BytesIO(sbom))],
        origin=SnapshotOrigin(repository_id="repo", sbom_bindings=(binding,)),
    )

    reader: SnapshotReader = LocalSnapshotReader(tmp_path, {project_id})
    snapshot = await reader.open(project_id, registration.snapshot_id)

    assert snapshot.manifest.project_id == project_id
    assert snapshot.manifest.version == 2
    assert snapshot.manifest.snapshot_id == registration.snapshot_id
    [file_ref] = snapshot.manifest.files
    [sbom_ref] = snapshot.manifest.sboms
    ref = BlobRef(sha256=file_ref.blob.sha256, size=len(source))
    assert await snapshot.read_blob(ref) == source
    assert await snapshot.read_blob(sbom_ref.blob) == sbom


async def test_unassigned_project_is_rejected_before_resolving_its_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lookup = Mock(side_effect=AssertionError("store accessed for an unassigned project"))
    monkeypatch.setattr(local_reader, "project_snapshot_store", lookup)
    reader = LocalSnapshotReader(tmp_path, {"assigned"})

    with pytest.raises(SnapshotNotFoundError, match=r"^snapshot_not_found$"):
        await reader.open("other", "0" * 64)

    lookup.assert_not_called()


async def test_reader_rejects_a_foreign_snapshot_even_in_the_requested_project_directory(
    tmp_path: Path,
) -> None:
    foreign_store = project_snapshot_store(tmp_path, "other")
    snapshot_id = foreign_store.build("other", [])
    reader = LocalSnapshotReader(tmp_path, {"assigned", "other"})
    assert (await reader.open("other", snapshot_id)).manifest.project_id == "other"

    with pytest.raises(SnapshotNotFoundError, match=r"^snapshot_not_found$"):
        await reader.open("assigned", snapshot_id)

    assigned_store = project_snapshot_store(tmp_path, "assigned")
    assert assigned_store.build("other", []) == snapshot_id
    with pytest.raises(SnapshotNotFoundError, match=r"^snapshot_not_found$"):
        await reader.open("assigned", snapshot_id)


async def test_read_blob_rejects_a_foreign_reference_and_a_wrong_size_before_io(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = project_snapshot_store(tmp_path, "demo")
    snapshot_id = store.build("demo", [("file", BytesIO(b"source"))])
    foreign_id = store.build("demo", [("other", BytesIO(b"secret"))])
    foreign_ref = store.load(foreign_id).files[0].blob
    snapshot = await LocalSnapshotReader(tmp_path, {"demo"}).open("demo", snapshot_id)
    ref = snapshot.manifest.files[0].blob
    read = Mock(side_effect=AssertionError("blob read before membership check"))
    monkeypatch.setattr(SnapshotStore, "read_blob", read)

    for invalid in (foreign_ref, BlobRef(sha256=ref.sha256, size=ref.size + 1)):
        with pytest.raises(SnapshotIntegrityError, match=r"^blob_outside_snapshot$"):
            await snapshot.read_blob(invalid)

    read.assert_not_called()


async def test_read_blob_detects_same_size_tampering_after_open(tmp_path: Path) -> None:
    store = project_snapshot_store(tmp_path, "demo")
    snapshot_id = store.build("demo", [("file", BytesIO(b"source"))])
    snapshot = await LocalSnapshotReader(tmp_path, {"demo"}).open("demo", snapshot_id)
    ref = snapshot.manifest.files[0].blob
    (store.blobs / ref.sha256).write_bytes(b"edited")

    with pytest.raises(SnapshotIntegrityError, match=r"^blob_integrity_mismatch$"):
        await snapshot.read_blob(ref)


async def test_open_preserves_manifest_integrity_errors(tmp_path: Path) -> None:
    store = project_snapshot_store(tmp_path, "demo")
    snapshot_id = store.build("demo", [])
    (store.manifests / snapshot_id).write_bytes(b"damaged")

    with pytest.raises(SnapshotIntegrityError, match=r"^manifest_digest_mismatch$") as error:
        await LocalSnapshotReader(tmp_path, {"demo"}).open("demo", snapshot_id)

    assert not isinstance(error.value, SnapshotNotFoundError)


async def test_reader_opens_without_writing_and_reads_outside_event_loop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = project_snapshot_store(tmp_path, "demo")
    snapshot_id = store.build("demo", [("file", BytesIO(b"source"))])
    event_loop_thread = get_ident()
    open_file = Path.open
    opened: list[Path] = []

    def open_read_only(path: Path, mode: str = "r") -> BinaryIO:
        assert mode == "rb"
        assert get_ident() != event_loop_thread
        opened.append(path)
        return open_file(path, "rb")

    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", open_read_only)
        patch.setattr(Path, "mkdir", Mock(side_effect=PermissionError("read-only volume")))
        reader = LocalSnapshotReader(tmp_path, {"demo"})
        snapshot = await reader.open("demo", snapshot_id)
        assert opened == [store.manifests / snapshot_id]
        ref = snapshot.manifest.files[0].blob
        assert await snapshot.read_blob(ref) == b"source"
        assert opened == [store.manifests / snapshot_id, store.blobs / ref.sha256]
