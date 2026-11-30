import json
import re
from collections.abc import Generator
from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import BinaryIO, Never

from pydantic import ValidationError

from .archive import open_tar_gz
from .limits import SnapshotUploadLimits
from .local_reader import project_snapshot_store
from .models import (
    BlobRef,
    Digest,
    GitRevision,
    Manifest,
    OciImageRef,
    SbomMediaType,
    SbomRef,
    SnapshotOrigin,
)
from .store import SnapshotError, SnapshotRegistration
from .upload_errors import SnapshotUploadError

_CHUNK = 64 * 1024
_NAMESPACE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*:[^#\s]+")
_SERIAL = re.compile(r"urn:uuid:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


@dataclass(frozen=True, slots=True)
class IncomingSbom:
    media_type: SbomMediaType
    sha256: Digest
    stream: BinaryIO


@dataclass(frozen=True, slots=True)
class SnapshotUpload:
    project_id: str
    revision: GitRevision
    archive: BinaryIO
    archive_sha256: Digest
    origin: SnapshotOrigin
    image: OciImageRef | None = None
    sboms: tuple[IncomingSbom, ...] = ()


def _reject_constant(_: str) -> Never:
    raise SnapshotUploadError("invalid_sbom")


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise SnapshotUploadError("invalid_sbom")
    return result


def _validate_sbom(stream: BinaryIO, media_type: SbomMediaType) -> None:
    try:
        document: object = json.load(
            stream, object_pairs_hook=_unique_fields, parse_constant=_reject_constant
        )
    except ValueError, RecursionError:
        raise SnapshotUploadError("invalid_sbom") from None

    if not isinstance(document, dict):
        raise SnapshotUploadError("invalid_sbom")
    if media_type == "application/spdx+json":
        namespace = document.get("documentNamespace")
        name = document.get("name")
        if (
            document.get("spdxVersion") != "SPDX-2.3"
            or document.get("SPDXID") != "SPDXRef-DOCUMENT"
            or document.get("dataLicense") != "CC0-1.0"
            or not isinstance(name, str)
            or not name.strip()
            or not isinstance(namespace, str)
            or not _NAMESPACE.fullmatch(namespace)
        ):
            raise SnapshotUploadError("invalid_sbom")
    elif media_type == "application/vnd.cyclonedx+json":
        version = document.get("specVersion")
        revision = document.get("version", None if version == "1.4" else 1)
        serial = document.get("serialNumber")
        if (
            document.get("bomFormat") != "CycloneDX"
            or version not in ("1.4", "1.5", "1.6", "1.7")
            or type(revision) is not int
            or revision < 1
            or (
                "serialNumber" in document
                and (not isinstance(serial, str) or not _SERIAL.fullmatch(serial))
            )
        ):
            raise SnapshotUploadError("invalid_sbom")
    else:
        raise SnapshotUploadError("invalid_sbom")


def _stage_sbom(sbom: IncomingSbom, path: Path, limit: int) -> SbomRef:
    digest = sha256()
    size = 0
    with path.open("w+b") as staged:
        while True:
            chunk = sbom.stream.read(min(_CHUNK, limit - size + 1))
            if not isinstance(chunk, bytes):
                raise SnapshotUploadError("invalid_sbom")
            if not chunk:
                break
            size += len(chunk)
            if size > limit:
                raise SnapshotUploadError("upload_limit_exceeded")
            digest.update(chunk)
            staged.write(chunk)
        actual = digest.hexdigest()
        if actual != sbom.sha256:
            raise SnapshotUploadError("sbom_sha256_mismatch")
        staged.seek(0)
        _validate_sbom(staged, sbom.media_type)

    return SbomRef(media_type=sbom.media_type, blob=BlobRef(sha256=actual, size=size))


def _sbom_streams(staging: Path, sboms: list[SbomRef]) -> Generator[tuple[SbomMediaType, BinaryIO]]:
    for index, sbom in enumerate(sboms):
        with (staging / str(index)).open("rb") as stream:
            yield sbom.media_type, stream


class SnapshotIngestService:
    """Register validated uploads from the current positions of caller-owned streams."""

    def __init__(
        self, root: Path, limits: SnapshotUploadLimits, *, staging_dir: Path | None = None
    ) -> None:
        self._root = root
        self._limits = limits
        self._staging_dir = staging_dir

    def ingest(self, upload: SnapshotUpload) -> SnapshotRegistration:
        if len(upload.sboms) > self._limits.max_sboms:
            raise SnapshotUploadError("upload_limit_exceeded")

        with TemporaryDirectory(dir=self._staging_dir) as temporary:
            staging = Path(temporary)
            sboms: list[SbomRef] = []
            payload = 0
            for index, sbom in enumerate(upload.sboms):
                limit = min(self._limits.max_sbom_bytes, self._limits.max_snapshot_bytes - payload)
                staged = _stage_sbom(sbom, staging / str(index), limit)
                sboms.append(staged)
                payload += staged.blob.size

            try:
                Manifest(
                    version=2,
                    project_id=upload.project_id,
                    revision=upload.revision,
                    files=(),
                    sboms=tuple(sboms),
                    image=upload.image,
                    origin=upload.origin,
                ).canonical_bytes()
            except ValidationError, UnicodeError:
                raise SnapshotUploadError("invalid_snapshot_metadata") from None

            with (
                open_tar_gz(
                    upload.archive,
                    expected_sha256=upload.archive_sha256,
                    limits=self._limits,
                    staging_dir=staging,
                    reserved_files=len(sboms),
                    reserved_bytes=payload,
                ) as files,
                closing(_sbom_streams(staging, sboms)) as artifacts,
            ):
                store = project_snapshot_store(self._root, upload.project_id)
                try:
                    return store.register(
                        upload.project_id,
                        files,
                        revision=upload.revision,
                        sboms=artifacts,
                        image=upload.image,
                        origin=upload.origin,
                    )
                except SnapshotError as exc:
                    if exc.args == ("manifest_too_large",):
                        raise SnapshotUploadError("upload_limit_exceeded") from None
                    raise
