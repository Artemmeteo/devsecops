import asyncio
from collections.abc import Set
from hashlib import sha256
from pathlib import Path

from .models import BlobRef, Digest, Manifest
from .store import SnapshotIntegrityError, SnapshotNotFoundError, SnapshotStore


def project_snapshot_store(root: Path, project_id: str) -> SnapshotStore:
    project_key = sha256(project_id.encode("utf-8")).hexdigest()
    return SnapshotStore(root / project_key)


class LocalVerifiedSnapshot:
    def __init__(self, store: SnapshotStore, manifest: Manifest) -> None:
        self._store = store
        self._manifest = manifest
        self._blob_refs = frozenset(item.blob for item in (*manifest.files, *manifest.sboms))

    @property
    def manifest(self) -> Manifest:
        return self._manifest

    async def read_blob(self, ref: BlobRef) -> bytes:
        if ref not in self._blob_refs:
            raise SnapshotIntegrityError("blob_outside_snapshot")
        return await asyncio.to_thread(self._store.read_blob, ref)


class LocalSnapshotReader:
    def __init__(self, root: Path, allowed_project_ids: Set[str]) -> None:
        self._root = root
        self._allowed_project_ids = frozenset(allowed_project_ids)

    async def open(self, project_id: str, snapshot_id: Digest) -> LocalVerifiedSnapshot:
        if project_id not in self._allowed_project_ids:
            raise SnapshotNotFoundError("snapshot_not_found")
        return await asyncio.to_thread(self._open, project_id, snapshot_id)

    def _open(self, project_id: str, snapshot_id: Digest) -> LocalVerifiedSnapshot:
        store = project_snapshot_store(self._root, project_id)
        manifest = store.load(snapshot_id)
        if manifest.project_id != project_id:
            raise SnapshotNotFoundError("snapshot_not_found")
        return LocalVerifiedSnapshot(store, manifest)
