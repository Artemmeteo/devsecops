import json
import re
import unicodedata
from hashlib import sha256
from ipaddress import IPv6Address
from typing import Annotated, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    TypeAdapter,
    field_validator,
    model_validator,
)

MAX_FILES = 10_000
MAX_BLOB_BYTES = 64 * 1024**2
MAX_SNAPSHOT_BYTES = 512 * 1024**2
type SbomMediaType = Literal["application/spdx+json", "application/vnd.cyclonedx+json"]
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
type GitRevision = Annotated[str, Field(pattern=r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")]
_GIT_REVISION = TypeAdapter(GitRevision)
_PlatformIdentifier = Annotated[str, Field(max_length=32, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")]


def relative_path(path: str) -> str:
    if (
        not isinstance(path, str)
        or len(path) > 1024
        or ":" in path
        or "\\" in path
        or any(part in {"", ".", ".."} for part in path.split("/"))
        or any(unicodedata.category(char).startswith("C") for char in path)
    ):
        raise ValueError("invalid_relative_path")
    return path


class ManifestModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True, strict=True)


class BlobRef(ManifestModel):
    """The SHA-256 is the storage key for the original bytes."""

    sha256: Digest
    size: int = Field(ge=0, le=MAX_BLOB_BYTES)


class SourceFileRef(ManifestModel):
    path: Annotated[str, AfterValidator(relative_path)]
    blob: BlobRef


class SbomRef(ManifestModel):
    media_type: SbomMediaType
    blob: BlobRef


_HOST_LABEL = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?"
_HOST = rf"(?:{_HOST_LABEL}(?:\.{_HOST_LABEL})*|\[[a-fA-F0-9:]+\])(?::[0-9]+)?"
_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_OCI_REF = re.compile(
    rf"(?:(?P<host>{_HOST})/)?{_COMPONENT}(?:/{_COMPONENT})*@sha256:[0-9a-f]{{64}}"
)


def _image_reference(value: str) -> str:
    match = _OCI_REF.fullmatch(value)
    if not match:
        raise ValueError("invalid_image_reference")
    host = match["host"] or ""
    if host.startswith("["):
        try:
            IPv6Address(host[1 : host.index("]")])
        except ValueError:
            raise ValueError("invalid_image_reference") from None
    return value


class OciImageRef(ManifestModel):
    reference: Annotated[
        str, Field(max_length=255 + len("@sha256:") + 64), AfterValidator(_image_reference)
    ]


class OciPlatform(ManifestModel):
    os: _PlatformIdentifier
    architecture: _PlatformIdentifier
    variant: _PlatformIdentifier | None = None


class RevisionSubject(ManifestModel):
    kind: Literal["revision"] = "revision"
    revision: GitRevision


class OciImageSubject(ManifestModel):
    kind: Literal["oci_image"] = "oci_image"
    image: OciImageRef


SbomSubject = Annotated[RevisionSubject | OciImageSubject, Field(discriminator="kind")]


class SbomBinding(ManifestModel):
    media_type: SbomMediaType
    blob_sha256: Digest
    subject: SbomSubject

    def sort_key(self) -> tuple[str, str, str, str]:
        subject = self.subject
        reference = (
            subject.revision if isinstance(subject, RevisionSubject) else subject.image.reference
        )
        return self.media_type, self.blob_sha256, subject.kind, reference


class SnapshotOrigin(ManifestModel):
    repository_id: str = Field(min_length=1)
    image_platform: OciPlatform | None = None
    sbom_bindings: tuple[SbomBinding, ...] = ()

    @field_validator("sbom_bindings")
    @classmethod
    def ordered_bindings(cls, bindings: tuple[SbomBinding, ...]) -> tuple[SbomBinding, ...]:
        if len(set(bindings)) != len(bindings):
            raise ValueError("duplicate_sbom_binding")
        return tuple(sorted(bindings, key=SbomBinding.sort_key))


class Manifest(ManifestModel):
    version: Literal[1, 2] = 1
    project_id: str = Field(min_length=1)
    revision: str | None = None
    files: tuple[SourceFileRef, ...]
    sboms: tuple[SbomRef, ...] = ()
    image: OciImageRef | None = None
    origin: SnapshotOrigin | None = None

    @field_validator("files")
    @classmethod
    def ordered_files(cls, files: tuple[SourceFileRef, ...]) -> tuple[SourceFileRef, ...]:
        return tuple(sorted(files, key=lambda item: item.path))

    @field_validator("sboms")
    @classmethod
    def ordered_sboms(cls, sboms: tuple[SbomRef, ...]) -> tuple[SbomRef, ...]:
        return tuple(
            sorted(sboms, key=lambda item: (item.media_type, item.blob.sha256, item.blob.size))
        )

    @model_validator(mode="after")
    def check_inventory(self) -> Self:
        if len(self.files) + len(self.sboms) > MAX_FILES:
            raise ValueError("too_many_files")
        if len({file.path for file in self.files}) != len(self.files):
            raise ValueError("duplicate_path")
        if sum(item.blob.size for item in (*self.files, *self.sboms)) > MAX_SNAPSHOT_BYTES:
            raise ValueError("snapshot_too_large")
        return self

    @model_validator(mode="after")
    def check_origin(self) -> Self:
        if self.version == 1:
            if self.origin is not None:
                raise ValueError("origin_requires_manifest_v2")
            return self
        if self.origin is None:
            raise ValueError("snapshot_origin_required")
        _GIT_REVISION.validate_python(self.revision)
        if self.image is not None and self.origin.image_platform is None:
            raise ValueError("image_platform_required")
        bindings = self.origin.sbom_bindings
        if {(b.media_type, b.blob_sha256) for b in bindings} != {
            (s.media_type, s.blob.sha256) for s in self.sboms
        }:
            raise ValueError("sbom_binding_inventory_mismatch")
        for binding in bindings:
            subject = binding.subject
            if isinstance(subject, RevisionSubject):
                if subject.revision != self.revision:
                    raise ValueError("sbom_subject_mismatch")
            elif subject.image != self.image:
                raise ValueError("sbom_subject_mismatch")
        return self

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            self.model_dump(mode="json", exclude={"origin"} if self.version == 1 else None),
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")

    @property
    def snapshot_id(self) -> str:
        return sha256(self.canonical_bytes()).hexdigest()
