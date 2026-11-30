import os
from collections.abc import Iterable
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import BinaryIO

from pydantic import TypeAdapter, ValidationError

from .models import (
    MAX_BLOB_BYTES,
    MAX_FILES,
    MAX_SNAPSHOT_BYTES,
    BlobRef,
    Digest,
    Manifest,
    OciImageRef,
    SbomMediaType,
    SbomRef,
    SnapshotOrigin,
    SourceFileRef,
    relative_path,
)

_DIGEST = TypeAdapter(Digest)
_CHUNK = 64 * 1024
_MAX_MANIFEST_BYTES = MAX_BLOB_BYTES


class SnapshotError(ValueError):
    """The supplied inputs cannot be stored as a snapshot."""


class SnapshotIntegrityError(SnapshotError):
    """Stored metadata or content does not match its reference."""


class SnapshotNotFoundError(SnapshotIntegrityError):
    """No manifest exists for the requested snapshot ID."""


@dataclass(frozen=True, slots=True)
class SnapshotRegistration:
    snapshot_id: Digest
    created: bool


def _fsync_path(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _prepare_root(root: Path) -> None:
    missing: list[Path] = []
    ancestor = root.absolute()
    while not ancestor.exists():
        missing.append(ancestor)
        ancestor = ancestor.parent
    # A concurrent initializer may have just created the nearest existing ancestor.
    if not ancestor.is_mount():
        _fsync_path(ancestor.parent)
    for path in reversed(missing):
        path.mkdir(mode=0o700, exist_ok=True)
        _fsync_path(path.parent)


def _stage_blob(stream: BinaryIO, directory: Path, remaining: int) -> BlobRef:
    digest = sha256()
    size = 0
    limit = min(MAX_BLOB_BYTES, remaining)
    temporary = directory / "incoming"
    with temporary.open("wb") as output:
        while True:
            requested = min(_CHUNK, limit - size + 1)
            try:
                chunk = stream.read(requested)
            except Exception:  # noqa: BLE001 - stream errors can include private source bytes.
                raise SnapshotError("stream_read_failed") from None
            if not isinstance(chunk, bytes):
                raise SnapshotError("invalid_binary_stream")
            if not chunk:
                break
            size += len(chunk)
            if size > limit:
                raise SnapshotError("blob_or_snapshot_too_large")
            digest.update(chunk)
            output.write(chunk)
    ref = BlobRef(sha256=digest.hexdigest(), size=size)
    temporary.replace(directory / ref.sha256)
    return ref


def _stage_manifest(
    directory: Path,
    project_id: str,
    files: Iterable[tuple[str, BinaryIO]],
    revision: str | None,
    sboms: Iterable[tuple[SbomMediaType, BinaryIO]],
    image: OciImageRef | None,
    origin: SnapshotOrigin | None,
) -> Manifest:
    paths: set[str] = set()
    sources: list[SourceFileRef] = []
    artifacts: list[SbomRef] = []
    remaining = MAX_SNAPSHOT_BYTES
    for path, stream in files:
        if len(sources) >= MAX_FILES:
            raise SnapshotError("too_many_files")
        relative_path(path)
        if path in paths:
            raise SnapshotError("duplicate_path")
        paths.add(path)
        blob = _stage_blob(stream, directory, remaining)
        remaining -= blob.size
        sources.append(SourceFileRef(path=path, blob=blob))
    for media_type, stream in sboms:
        if len(sources) + len(artifacts) >= MAX_FILES:
            raise SnapshotError("too_many_files")
        blob = _stage_blob(stream, directory, remaining)
        remaining -= blob.size
        artifacts.append(SbomRef(media_type=media_type, blob=blob))
    return Manifest(
        version=1 if origin is None else 2,
        project_id=project_id,
        revision=revision,
        files=tuple(sources),
        sboms=tuple(artifacts),
        image=image,
        origin=origin,
    )


class SnapshotStore:
    """Local store. Streams are consumed from their current positions and belong to the caller."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.blobs = root / "blobs"
        self.manifests = root / "manifests"

    def build(
        self,
        project_id: str,
        files: Iterable[tuple[str, BinaryIO]],
        *,
        revision: str | None = None,
        sboms: Iterable[tuple[SbomMediaType, BinaryIO]] = (),
        image: OciImageRef | None = None,
    ) -> str:
        return self.register(
            project_id, files, revision=revision, sboms=sboms, image=image
        ).snapshot_id

    def register(
        self,
        project_id: str,
        files: Iterable[tuple[str, BinaryIO]],
        *,
        revision: str | None = None,
        sboms: Iterable[tuple[SbomMediaType, BinaryIO]] = (),
        image: OciImageRef | None = None,
        origin: SnapshotOrigin | None = None,
    ) -> SnapshotRegistration:
        if not self.blobs.is_dir():
            _prepare_root(self.root)
        self.blobs.mkdir(mode=0o700, exist_ok=True)
        self.manifests.mkdir(mode=0o700, exist_ok=True)
        _fsync_path(self.root)
        with TemporaryDirectory(dir=self.root) as staging:
            directory = Path(staging)
            try:
                manifest = _stage_manifest(
                    directory, project_id, files, revision, sboms, image, origin
                )
                content = manifest.canonical_bytes()
            except SnapshotError:
                raise
            except ValueError, OSError:
                raise SnapshotError("invalid_snapshot_inputs") from None

            if len(content) > _MAX_MANIFEST_BYTES:
                raise SnapshotError("manifest_too_large")
            snapshot_id = sha256(content).hexdigest()
            for staged in list(directory.iterdir()):
                _fsync_path(staged)
                staged.replace(self.blobs / staged.name)
            _fsync_path(self.blobs)
            temporary = directory / "manifest"
            temporary.write_bytes(content)
            _fsync_path(temporary)
            published = self.manifests / snapshot_id
            try:
                os.link(temporary, published)
            except FileExistsError:
                self.load(snapshot_id)
                _fsync_path(published)
                created = False
            else:
                created = True
            _fsync_path(self.manifests)
        return SnapshotRegistration(snapshot_id=snapshot_id, created=created)

    def load(self, snapshot_id: str) -> Manifest:
        try:
            digest = _DIGEST.validate_python(snapshot_id, strict=True)
            with (self.manifests / digest).open("rb") as stream:
                size = os.fstat(stream.fileno()).st_size
                if size > _MAX_MANIFEST_BYTES:
                    raise SnapshotIntegrityError("manifest_too_large")
                content = stream.read(size + 1)
            if len(content) != size or sha256(content).hexdigest() != digest:
                raise SnapshotIntegrityError("manifest_digest_mismatch")
            manifest = Manifest.model_validate_json(content)
            if manifest.canonical_bytes() != content:
                raise SnapshotIntegrityError("noncanonical_manifest")
        except FileNotFoundError:
            raise SnapshotNotFoundError("snapshot_not_found") from None
        except ValidationError, OSError:
            raise SnapshotIntegrityError("invalid_manifest") from None
        return manifest

    def read_blob(self, ref: BlobRef) -> bytes:
        try:
            with (self.blobs / ref.sha256).open("rb") as stream:
                content = stream.read(ref.size + 1)
        except OSError:
            raise SnapshotIntegrityError("blob_unavailable") from None
        if len(content) != ref.size or sha256(content).hexdigest() != ref.sha256:
            raise SnapshotIntegrityError("blob_integrity_mismatch")
        return content

    def verify(self, snapshot_id: str) -> Manifest:
        """Verify the manifest and every local blob, including SBOMs."""
        manifest = self.load(snapshot_id)
        for ref in {item.blob for item in (*manifest.files, *manifest.sboms)}:
            self.read_blob(ref)
        return manifest
