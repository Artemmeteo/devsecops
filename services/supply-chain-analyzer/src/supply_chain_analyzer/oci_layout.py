"""Verification of a private, single-image OCI layout after the writer exits."""

import hashlib
import os
import stat
from pathlib import Path

from pydantic import Field

from supply_chain_analyzer.json_input import decode_json
from supply_chain_analyzer.local_files import open_regular_file, read_bounded_file
from supply_chain_analyzer.models import _Model
from supply_chain_analyzer.oci_manifest import (
    DEFAULT_LIMITS,
    DOCKER_MANIFEST,
    DOCUMENT_FIELDS,
    OCI_INDEX,
    OCI_MANIFEST,
    ManifestError,
    ManifestLimits,
    check_field_spelling,
    parse_descriptor,
    validate_image_manifest,
)
from supply_chain_analyzer.registry import ImageDescriptor, Platform, ResolvedImage, Sha256

_OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
_OCI_GZIP = "application/vnd.oci.image.layer.v1.tar+gzip"
_DOCKER_TO_OCI = {
    "application/vnd.docker.container.image.v1+json": _OCI_CONFIG,
    "application/vnd.docker.image.rootfs.diff.tar.gzip": _OCI_GZIP,
}


class LayoutError(ValueError):
    """Stable failure code, safe for the worker."""


class VerifiedLayout(_Model):
    path: Path = Field(repr=False, exclude=True)
    upstream_digest: Sha256
    local_digest: Sha256
    config_digest: Sha256
    platform: Platform


def _object(raw: bytes) -> dict[str, object]:
    obj = decode_json(raw)
    if not isinstance(obj, dict):
        raise LayoutError("invalid_layout")
    return obj


def _index_entry(raw: bytes, limits: ManifestLimits) -> tuple[ImageDescriptor, Platform | None]:
    index = _object(raw)
    check_field_spelling(index, DOCUMENT_FIELDS)
    entries = index.get("manifests")
    if (
        type(index.get("schemaVersion")) is not int
        or index["schemaVersion"] != 2
        or index.get("mediaType", OCI_INDEX) != OCI_INDEX
        or index.keys() & {"config", "layers", "subject", "artifactType"}
        or not isinstance(entries, list)
        or len(entries) != 1
    ):
        raise LayoutError("invalid_layout_index")
    desc = parse_descriptor(entries[0], {OCI_MANIFEST}, limits.max_metadata_bytes)
    platform = Platform(**desc.platform.model_dump()) if desc.platform else None
    return ImageDescriptor(media_type=desc.media_type, size=desc.size, digest=desc.digest), platform


def _blob_path(digest: Sha256) -> Path:
    return Path("blobs", "sha256", digest.removeprefix("sha256:"))


def _check_entries(directory: Path, expected: set[str]) -> None:
    with os.scandir(directory) as entries:
        for entry in entries:
            info = entry.stat(follow_symlinks=False)
            if entry.name not in expected or not (
                stat.S_ISDIR(info.st_mode) or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
            ):
                raise LayoutError("unexpected_layout_entry")


def _hash_layer(path: Path, desc: ImageDescriptor) -> None:
    with open_regular_file(path, _blob_path(desc.digest)) as stream:
        if os.fstat(stream.fileno()).st_size != desc.size:
            raise LayoutError("blob_size_mismatch")
        digest = hashlib.sha256()
        remaining = desc.size
        while remaining:
            chunk = stream.read(min(1024**2, remaining))
            if not chunk:
                raise LayoutError("blob_size_mismatch")
            digest.update(chunk)
            remaining -= len(chunk)
        if stream.read(1) or "sha256:" + digest.hexdigest() != desc.digest:
            raise LayoutError("blob_digest_mismatch")


def _matches(expected: Platform, actual: Platform) -> bool:
    return (expected.os, expected.architecture) == (actual.os, actual.architecture) and (
        expected.variant is None or expected.variant == actual.variant
    )


def _verify(
    path: Path,
    resolved: ResolvedImage,
    requested_platform: Platform | None,
    limits: ManifestLimits,
    max_layout_bytes: int,
) -> VerifiedLayout:
    if not stat.S_ISDIR(path.lstat().st_mode):
        raise LayoutError("invalid_layout")
    _check_entries(path, {"index.json", "oci-layout", "blobs"})
    _check_entries(path / "blobs", {"sha256"})
    marker = read_bounded_file(path, Path("oci-layout"), limits.max_metadata_bytes)
    marker_doc = _object(marker)
    check_field_spelling(marker_doc, ("imageLayoutVersion",))
    if marker_doc.get("imageLayoutVersion") != "1.0.0":
        raise LayoutError("invalid_layout_version")
    index = read_bounded_file(path, Path("index.json"), limits.max_metadata_bytes)
    entry, index_platform = _index_entry(index, limits)
    if resolved.manifest.media_type == OCI_MANIFEST and entry.digest != resolved.manifest_digest:
        raise LayoutError("manifest_digest_mismatch")
    raw = read_bounded_file(path, _blob_path(entry.digest), entry.size)
    if len(raw) != entry.size:
        raise LayoutError("manifest_size_mismatch")
    local = validate_image_manifest(raw, entry.digest, media_type=OCI_MANIFEST, limits=limits)
    upstream = resolved.manifest
    if upstream.media_type not in {OCI_MANIFEST, DOCKER_MANIFEST}:
        raise LayoutError("unsupported_media_type")
    source_blobs = (upstream.config, *upstream.layers)
    local_blobs = (local.config, *local.layers)
    if [(b.digest, b.size) for b in source_blobs] != [(b.digest, b.size) for b in local_blobs]:
        raise LayoutError("image_content_mismatch")
    if upstream.media_type == DOCKER_MANIFEST:
        for source, output in zip(source_blobs, local_blobs, strict=True):
            if output.media_type != _DOCKER_TO_OCI.get(source.media_type, source.media_type):
                raise LayoutError("image_content_mismatch")
    sizes = {b.digest: b.size for b in (entry, *local_blobs)}
    if len(marker) + len(index) + sum(sizes.values()) > max_layout_bytes:
        raise LayoutError("layout_quota")
    _check_entries(path / "blobs" / "sha256", {_blob_path(d).name for d in sizes})
    config = read_bounded_file(path, _blob_path(local.config.digest), local.config.size)
    if len(config) != local.config.size:
        raise LayoutError("blob_size_mismatch")
    if "sha256:" + hashlib.sha256(config).hexdigest() != local.config.digest:
        raise LayoutError("blob_digest_mismatch")
    doc = _object(config)
    check_field_spelling(doc, ("os", "architecture", "variant"))
    actual = Platform.model_validate(
        {k: doc[k] for k in ("os", "architecture", "variant") if k in doc}
    )
    for expected in (requested_platform, resolved.platform, index_platform):
        if expected is not None and not _matches(expected, actual):
            raise LayoutError("platform_mismatch")
    for layer in dict.fromkeys(local.layers):
        _hash_layer(path, layer)
    return VerifiedLayout(
        path=path,
        upstream_digest=resolved.manifest_digest,
        local_digest=entry.digest,
        config_digest=local.config.digest,
        platform=actual,
    )


def verify_local_layout(
    path: Path,
    resolved: ResolvedImage,
    requested_platform: Platform | None = None,
    *,
    limits: ManifestLimits = DEFAULT_LIMITS,
    max_layout_bytes: int = 5 * 1024**3,
) -> VerifiedLayout:
    """Verify bytes in a private layout under exclusive worker ownership."""
    try:
        return _verify(path, resolved, requested_platform, limits, max_layout_bytes)
    except LayoutError:
        raise
    except ManifestError as exc:
        raise LayoutError(str(exc)) from None
    except OSError, ValueError, RecursionError:
        pass
    raise LayoutError("invalid_layout")
