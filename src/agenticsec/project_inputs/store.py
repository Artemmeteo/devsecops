import os
from collections.abc import Iterable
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
        project_id=project_id,
        revision=revision,
        files=tuple(sources),
        sboms=tuple(artifacts),
        image=image,
    )


class SnapshotStore:
    """Local store. Streams are consumed from their current positions and belong to the caller."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.blobs = root / "blobs"
        self.manifests = root / "manifests"
        self.blobs.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.manifests.mkdir(mode=0o700, parents=True, exist_ok=True)

    def build(
        self,
        project_id: str,
        files: Iterable[tuple[str, BinaryIO]],
        *,
        revision: str | None = None,
        sboms: Iterable[tuple[SbomMediaType, BinaryIO]] = (),
        image: OciImageRef | None = None,
    ) -> str:
        with TemporaryDirectory(dir=self.root) as staging:
            directory = Path(staging)
            try:
                manifest = _stage_manifest(directory, project_id, files, revision, sboms, image)
                content = manifest.canonical_bytes()
            except SnapshotError:
                raise
            except ValueError, OSError:
                raise SnapshotError("invalid_snapshot_inputs") from None

            if len(content) > _MAX_MANIFEST_BYTES:
                raise SnapshotError("manifest_too_large")
            snapshot_id = sha256(content).hexdigest()
            for staged in list(directory.iterdir()):
                staged.replace(self.blobs / staged.name)
            temporary = directory / "manifest"
            temporary.write_bytes(content)
            temporary.replace(self.manifests / snapshot_id)
        return snapshot_id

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
