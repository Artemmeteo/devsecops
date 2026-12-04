"""Small, in-memory image fixtures with the same blobs in both manifest formats."""

import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path

from supply_chain_analyzer.oci_manifest import (
    DOCKER_MANIFEST,
    OCI_INDEX,
    OCI_MANIFEST,
    validate_image_manifest,
)
from supply_chain_analyzer.registry import (
    AuthorizedReference,
    Platform,
    RegistryGrant,
    ResolvedImage,
)


def digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def encode(obj: object) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode()


def descriptor(media: str, raw: bytes) -> dict[str, object]:
    return {"size": len(raw), "digest": digest(raw), "mediaType": media}


def tar_layer(name: str) -> bytes:
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        archive.addfile(tarfile.TarInfo(name))
    return stream.getvalue()


ARM = Platform(os="linux", architecture="arm64", variant="v8")
GRANT = RegistryGrant(project_id="p", registry="registry.example", repository_prefix="team")
RAW_LAYERS = tuple(tar_layer(name) for name in ("first", "second"))
LAYERS = tuple(gzip.compress(raw, mtime=0) for raw in RAW_LAYERS)
CONFIG = encode(
    ARM.model_dump()
    | {"rootfs": {"type": "layers", "diff_ids": [digest(raw) for raw in RAW_LAYERS]}}
)


def manifest(
    media: str = OCI_MANIFEST, config: bytes = CONFIG, layers: tuple[bytes, ...] = LAYERS
) -> bytes:
    if media == DOCKER_MANIFEST:
        config_type = "application/vnd.docker.container.image.v1+json"
        layer_type = "application/vnd.docker.image.rootfs.diff.tar.gzip"
    else:
        config_type = "application/vnd.oci.image.config.v1+json"
        layer_type = "application/vnd.oci.image.layer.v1.tar+gzip"
    return encode(
        {
            "schemaVersion": 2,
            "mediaType": media,
            "config": descriptor(config_type, config),
            "layers": [descriptor(layer_type, raw) for raw in layers],
        }
    )


def resolved(raw: bytes) -> ResolvedImage:
    target = AuthorizedReference(
        project_id="p", registry="registry.example", repository="team/app", digest=digest(raw)
    )
    return ResolvedImage(
        reference=target,
        manifest_digest=digest(raw),
        platform=ARM,
        manifest=validate_image_manifest(raw, target.digest),
    )


def blob_path(path: Path, raw: bytes) -> Path:
    return path / "blobs" / "sha256" / hashlib.sha256(raw).hexdigest()


def write_layout(
    path: Path, raw: bytes, config: bytes = CONFIG, layers: tuple[bytes, ...] = LAYERS
) -> None:
    (path / "blobs" / "sha256").mkdir(parents=True)
    (path / "oci-layout").write_bytes(encode({"imageLayoutVersion": "1.0.0"}))
    (path / "index.json").write_bytes(
        encode(
            {
                "schemaVersion": 2,
                "mediaType": OCI_INDEX,
                "manifests": [descriptor(OCI_MANIFEST, raw)],
            }
        )
    )
    for blob in (raw, config, *layers):
        blob_path(path, blob).write_bytes(blob)
