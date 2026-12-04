import json
import os
from pathlib import Path

import pytest
from oci_samples import ARM, CONFIG, LAYERS, blob_path, digest, manifest, resolved, write_layout

from supply_chain_analyzer.oci_layout import LayoutError, verify_local_layout
from supply_chain_analyzer.oci_manifest import DOCKER_MANIFEST, OCI_MANIFEST
from supply_chain_analyzer.registry import Platform


@pytest.mark.parametrize("media", [OCI_MANIFEST, DOCKER_MANIFEST])
def test_verifies_ordered_blobs_and_records_both_manifest_digests(
    tmp_path: Path, media: str
) -> None:
    upstream, local = manifest(media), manifest()
    write_layout(tmp_path, local)
    result = verify_local_layout(tmp_path, resolved(upstream), ARM)
    assert (result.upstream_digest, result.local_digest) == (digest(upstream), digest(local))
    assert (result.upstream_digest == result.local_digest) == (media == OCI_MANIFEST)
    assert result.path == tmp_path and result.platform == ARM


@pytest.mark.parametrize("blob", [CONFIG, *LAYERS])
@pytest.mark.parametrize("change", ["truncate", "corrupt"])
def test_verifies_config_and_layer_bytes(tmp_path: Path, blob: bytes, change: str) -> None:
    raw = manifest()
    write_layout(tmp_path, raw)
    content = blob[:-1] if change == "truncate" else bytes([blob[0] ^ 1]) + blob[1:]
    blob_path(tmp_path, blob).write_bytes(content)
    code = "blob_size_mismatch" if change == "truncate" else "blob_digest_mismatch"
    with pytest.raises(LayoutError, match=code):
        verify_local_layout(tmp_path, resolved(raw))


def test_oci_manifest_must_remain_byte_identical(tmp_path: Path) -> None:
    upstream = manifest()
    write_layout(tmp_path, upstream + b"\n")
    with pytest.raises(LayoutError, match="manifest_digest_mismatch"):
        verify_local_layout(tmp_path, resolved(upstream))


@pytest.mark.parametrize(
    ("config", "layers"), [(CONFIG + b" ", LAYERS), (CONFIG, LAYERS[::-1]), (CONFIG, LAYERS[:1])]
)
def test_conversion_rejects_replaced_config_or_layers(
    tmp_path: Path, config: bytes, layers: tuple[bytes, ...]
) -> None:
    upstream, local = manifest(DOCKER_MANIFEST), manifest(config=config, layers=layers)
    write_layout(tmp_path, local, config, layers)
    with pytest.raises(LayoutError, match="image_content_mismatch"):
        verify_local_layout(tmp_path, resolved(upstream))


@pytest.mark.parametrize("origin", ["request", "selected"])
def test_config_must_confirm_each_platform(tmp_path: Path, origin: str) -> None:
    raw = manifest()
    write_layout(tmp_path, raw)
    wrong = Platform(os="linux", architecture="arm64", variant="v9")
    image = resolved(raw)
    if origin == "selected":
        image = image.model_copy(update={"platform": wrong})
    with pytest.raises(LayoutError, match="platform_mismatch"):
        verify_local_layout(tmp_path, image, wrong if origin == "request" else ARM)


@pytest.mark.parametrize("entry", ["symbolic", "hard", "extra"])
def test_layout_handoff_excludes_aliases_and_unverified_blobs(tmp_path: Path, entry: str) -> None:
    path = tmp_path / "layout"
    raw = manifest()
    write_layout(path, raw)
    blob = blob_path(path, LAYERS[0])
    external = tmp_path / "external"
    if entry == "extra":
        (blob.parent / ("0" * 64)).write_bytes(b"extra")
    else:
        blob.rename(external)
        if entry == "symbolic":
            blob.symlink_to(external)
        else:
            os.link(external, blob)
    with pytest.raises(LayoutError, match="unexpected_layout_entry"):
        verify_local_layout(path, resolved(raw))


def test_final_quota_includes_index_and_layout_marker(tmp_path: Path) -> None:
    raw = manifest()
    write_layout(tmp_path, raw)
    total = sum(len(b) for b in (raw, CONFIG, *LAYERS))
    with pytest.raises(LayoutError, match="layout_quota"):
        verify_local_layout(tmp_path, resolved(raw), max_layout_bytes=total)


def test_local_manifest_hash_is_verified_against_index(tmp_path: Path) -> None:
    raw = manifest()
    write_layout(tmp_path, raw)
    blob_path(tmp_path, raw).write_bytes(raw[:-1] + b" ")
    with pytest.raises(LayoutError, match="manifest_digest_mismatch"):
        verify_local_layout(tmp_path, resolved(raw))


@pytest.mark.parametrize(
    ("field", "value", "code"),
    [
        ("data", "cHJpdmF0ZQ==", "embedded_descriptor_data"),
        ("URLs", ["https://example.invalid/private"], "ambiguous_manifest_field"),
        ("urls", ["https://example.invalid/private"], "external_descriptor_url"),
        ("platform", {"architecture": "amd64", "os": "linux"}, "platform_mismatch"),
    ],
)
def test_local_index_descriptor_is_validated(
    tmp_path: Path, field: str, value: object, code: str
) -> None:
    raw = manifest()
    write_layout(tmp_path, raw)
    index = tmp_path / "index.json"
    document = json.loads(index.read_bytes())
    document["manifests"][0][field] = value
    index.write_bytes(json.dumps(document).encode())
    with pytest.raises(LayoutError, match=code):
        verify_local_layout(tmp_path, resolved(raw))
