import json
import re
import unicodedata
from hashlib import sha256
from ipaddress import IPv6Address
from typing import Annotated, Literal, Self

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator, model_validator

MAX_FILES = 10_000
MAX_BLOB_BYTES = 64 * 1024**2
MAX_SNAPSHOT_BYTES = 512 * 1024**2
type SbomMediaType = Literal["application/spdx+json", "application/vnd.cyclonedx+json"]
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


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


class Manifest(ManifestModel):
    version: Literal[1] = 1
    project_id: str = Field(min_length=1)
    revision: str | None = None
    files: tuple[SourceFileRef, ...]
    sboms: tuple[SbomRef, ...] = ()
    image: OciImageRef | None = None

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

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            self.model_dump(mode="json"),
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")

    @property
    def snapshot_id(self) -> str:
        return sha256(self.canonical_bytes()).hexdigest()
