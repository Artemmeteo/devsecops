"""Digest-pinned resolution of OCI and Docker schema-2 image metadata."""

import asyncio
import hashlib
from collections.abc import Collection
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from supply_chain_analyzer.json_input import decode_json
from supply_chain_analyzer.models import _Model
from supply_chain_analyzer.registry import (
    AuthorizedReference,
    ImageDescriptor,
    ImageFetcher,
    ImageManifest,
    ManifestContent,
    Platform,
    PlatformToken,
    RegistryError,
    RegistryGrant,
    RegistryImageRequest,
    ResolvedImage,
    Sha256,
    authorize_reference,
)

OCI_INDEX = "application/vnd.oci.image.index.v1+json"
DOCKER_LIST = "application/vnd.docker.distribution.manifest.list.v2+json"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
DOCKER_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json"
_CONFIG = {
    "application/vnd.oci.image.config.v1+json",
    "application/vnd.docker.container.image.v1+json",
}
_LAYER = {
    "application/vnd.oci.image.layer.v1.tar",
    "application/vnd.oci.image.layer.v1.tar+gzip",
    "application/vnd.oci.image.layer.v1.tar+zstd",
    "application/vnd.docker.image.rootfs.diff.tar.gzip",
}
_MANIFEST = {OCI_MANIFEST, DOCKER_MANIFEST}


class ManifestLimits(_Model):
    max_metadata_bytes: int = Field(default=4 * 1024**2, gt=0)
    max_descriptors: int = Field(default=256, gt=0)
    max_layer_bytes: int = Field(default=1024**3, gt=0)
    max_total_layer_bytes: int = Field(default=4 * 1024**3, gt=0)


DEFAULT_LIMITS = ManifestLimits()


class ManifestError(ValueError):
    """Invalid or unsupported registry metadata. Messages are stable reason codes."""


class _Platform(BaseModel):
    model_config = ConfigDict(strict=True, extra="ignore")
    os: PlatformToken
    architecture: PlatformToken
    variant: PlatformToken | None = None


class _Descriptor(BaseModel):
    model_config = ConfigDict(strict=True, extra="ignore", hide_input_in_errors=True)
    media_type: str = Field(alias="mediaType")
    digest: Sha256
    size: Annotated[int, Field(ge=0)]
    urls: list[str] = Field(default_factory=list)
    platform: _Platform | None = None


def check_field_spelling(obj: dict[str, object], fields: tuple[str, ...]) -> None:
    # containers/image decodes struct fields case-insensitively. Both readers must
    # agree on which value controls each digest, media type and external reference.
    folded = {name.casefold() for name in fields}
    if any(key not in fields and key.casefold() in folded for key in obj):
        raise ManifestError("ambiguous_manifest_field")


DOCUMENT_FIELDS = (
    "schemaVersion",
    "mediaType",
    "config",
    "layers",
    "manifests",
    "artifactType",
    "subject",
)


def parse_descriptor(value: object, accepted: set[str], limit: int) -> _Descriptor:
    if isinstance(value, dict):
        check_field_spelling(value, ("mediaType", "size", "digest", "data", "urls", "platform"))
        if "data" in value:
            raise ManifestError("embedded_descriptor_data")
        if isinstance(platform := value.get("platform"), dict):
            check_field_spelling(platform, ("os", "architecture", "variant"))
    try:
        desc = _Descriptor.model_validate(value)
    except ValidationError:
        pass
    else:
        if desc.urls:
            raise ManifestError("external_descriptor_url")
        if desc.media_type not in accepted:
            raise ManifestError("unsupported_media_type")
        if desc.size > limit:
            raise ManifestError("descriptor_size_limit")
        return desc
    raise ManifestError("invalid_descriptor")


def _document(
    content: ManifestContent, digest: str, limits: ManifestLimits
) -> tuple[str, dict[str, object]]:
    raw = content.raw
    if len(raw) > limits.max_metadata_bytes:
        raise ManifestError("metadata_size_limit")
    if "sha256:" + hashlib.sha256(raw).hexdigest() != digest:
        raise ManifestError("manifest_digest_mismatch")
    try:
        value = decode_json(raw)
    except ValueError, RecursionError:
        pass
    else:
        if (
            not isinstance(value, dict)
            or type(value.get("schemaVersion")) is not int
            or value["schemaVersion"] != 2
        ):
            raise ManifestError("invalid_manifest")
        check_field_spelling(value, DOCUMENT_FIELDS)
        if "artifactType" in value or "subject" in value:
            raise ManifestError("unsupported_artifact")
        media = value.get("mediaType", content.media_type)
        if not isinstance(media, str) or (
            content.media_type is not None and media != content.media_type
        ):
            raise ManifestError("invalid_media_type")
        return media, value
    raise ManifestError("invalid_manifest")


def _blob(value: object, accepted: set[str], limit: int) -> ImageDescriptor:
    desc = parse_descriptor(value, accepted, limit)
    return ImageDescriptor(media_type=desc.media_type, digest=desc.digest, size=desc.size)


def _image(media: str, doc: dict[str, object], limits: ManifestLimits) -> ImageManifest:
    if media not in _MANIFEST:
        raise ManifestError("unsupported_media_type")
    layers = doc.get("layers")
    if not isinstance(layers, list) or "manifests" in doc:
        raise ManifestError("invalid_manifest")
    if len(layers) + 1 > limits.max_descriptors:
        raise ManifestError("descriptor_count_limit")
    config = _blob(doc.get("config"), _CONFIG, limits.max_metadata_bytes)
    blobs = tuple(_blob(item, _LAYER, limits.max_layer_bytes) for item in layers)
    if sum(blob.size for blob in blobs) > limits.max_total_layer_bytes:
        raise ManifestError("total_layer_size_limit")
    return ImageManifest(media_type=media, config=config, layers=blobs)


def validate_image_manifest(
    raw: bytes,
    digest: str,
    *,
    media_type: str | None = None,
    limits: ManifestLimits = DEFAULT_LIMITS,
) -> ImageManifest:
    media, doc = _document(ManifestContent(raw=raw, media_type=media_type), digest, limits)
    return _image(media, doc, limits)


def _select(
    doc: dict[str, object], platform: Platform | None, limits: ManifestLimits
) -> tuple[_Descriptor, Platform]:
    if platform is None:
        raise ManifestError("platform_required")
    entries = doc.get("manifests")
    if not isinstance(entries, list) or "config" in doc or "layers" in doc:
        raise ManifestError("invalid_index")
    if len(entries) > limits.max_descriptors:
        raise ManifestError("descriptor_count_limit")
    matches: list[tuple[_Descriptor, Platform]] = []
    for entry in entries:
        desc = parse_descriptor(entry, _MANIFEST, limits.max_metadata_bytes)
        info = desc.platform
        if info is None:
            continue
        if (info.os, info.architecture) == (platform.os, platform.architecture) and (
            platform.variant is None or platform.variant == info.variant
        ):
            matches.append(
                (desc, Platform(os=info.os, architecture=info.architecture, variant=info.variant))
            )
    if not matches:
        raise ManifestError("platform_not_found")
    if len(matches) != 1:
        raise ManifestError("platform_ambiguous")
    return matches[0]


async def _read(
    fetcher: ImageFetcher, target: AuthorizedReference, digest: str, limit: int
) -> ManifestContent:
    try:
        return await fetcher.read_manifest(target, digest, max_bytes=limit)
    except OSError:
        pass
    raise RegistryError("registry_unavailable")


async def resolve_manifest(
    request: RegistryImageRequest,
    grants: Collection[RegistryGrant],
    fetcher: ImageFetcher,
    *,
    limits: ManifestLimits = DEFAULT_LIMITS,
) -> ResolvedImage:
    target = authorize_reference(request.project_id, request.reference, grants)
    root = await _read(fetcher, target, target.digest, limits.max_metadata_bytes)
    media, doc = await asyncio.to_thread(_document, root, target.digest, limits)
    digest = target.digest
    selected = None
    if media in {OCI_INDEX, DOCKER_LIST}:
        desc, selected = _select(doc, request.platform, limits)
        child = await _read(fetcher, target, desc.digest, desc.size)
        if len(child.raw) != desc.size:
            raise ManifestError("manifest_size_mismatch")
        if child.media_type is not None and child.media_type != desc.media_type:
            raise ManifestError("invalid_media_type")
        manifest = await asyncio.to_thread(
            validate_image_manifest,
            child.raw,
            desc.digest,
            media_type=desc.media_type,
            limits=limits,
        )
        digest = desc.digest
    else:
        manifest = _image(media, doc, limits)
    return ResolvedImage(
        reference=target, manifest_digest=digest, platform=selected, manifest=manifest
    )
