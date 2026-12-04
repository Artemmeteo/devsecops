import asyncio
import hashlib
import json

import pytest

from supply_chain_analyzer.oci_manifest import (
    DEFAULT_LIMITS,
    DOCKER_LIST,
    DOCKER_MANIFEST,
    OCI_INDEX,
    OCI_MANIFEST,
    ManifestError,
    ManifestLimits,
    resolve_manifest,
    validate_image_manifest,
)
from supply_chain_analyzer.registry import (
    AuthorizedReference,
    ManifestContent,
    Platform,
    RegistryError,
    RegistryGrant,
    RegistryImageRequest,
    ResolvedImage,
)

OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
OCI_LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
GRANT = RegistryGrant(project_id="alpha", registry="registry.example", repository_prefix="team")


def digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def descriptor(media: str, raw: bytes) -> dict[str, object]:
    return {"mediaType": media, "digest": digest(raw), "size": len(raw)}


def manifest(media: str = OCI_MANIFEST) -> dict[str, object]:
    config = (
        OCI_CONFIG if media == OCI_MANIFEST else "application/vnd.docker.container.image.v1+json"
    )
    layer = (
        OCI_LAYER if media == OCI_MANIFEST else "application/vnd.docker.image.rootfs.diff.tar.gzip"
    )
    return {
        "schemaVersion": 2,
        "mediaType": media,
        "config": descriptor(config, b"{}"),
        "layers": [descriptor(layer, b"compressed layer")],
    }


def encode(doc: dict[str, object]) -> bytes:
    return json.dumps(doc, indent=1).encode()


def index(entries: list[dict[str, object]], media: str = OCI_INDEX) -> bytes:
    return encode({"schemaVersion": 2, "mediaType": media, "manifests": entries})


def entry(
    raw: bytes, architecture: str, variant: str | None = None, media: str = OCI_MANIFEST
) -> dict[str, object]:
    platform = {"os": "linux", "architecture": architecture}
    if variant:
        platform["variant"] = variant
    return descriptor(media, raw) | {"platform": platform}


class Fetcher:
    def __init__(self, root: bytes, child: bytes = b"") -> None:
        self.payloads = [root, child]
        self.calls: list[tuple[str, int]] = []

    async def read_manifest(
        self, target: AuthorizedReference, digest: str, *, max_bytes: int
    ) -> ManifestContent:
        assert target.repository == "team/service"
        self.calls.append((digest, max_bytes))
        return ManifestContent(raw=self.payloads[len(self.calls) - 1])


def resolve(
    fetcher: Fetcher, platform: Platform | None, limits: ManifestLimits = DEFAULT_LIMITS
) -> ResolvedImage:
    request = RegistryImageRequest(
        project_id="alpha",
        reference="registry.example/team/service@" + digest(fetcher.payloads[0]),
        platform=platform,
    )
    return asyncio.run(resolve_manifest(request, [GRANT], fetcher, limits=limits))


@pytest.mark.parametrize(
    ("media", "index_type"), [(OCI_MANIFEST, OCI_INDEX), (DOCKER_MANIFEST, DOCKER_LIST)]
)
def test_unique_platform_is_selected_and_child_verified(media: str, index_type: str) -> None:
    raw = encode(manifest(media))
    root = index(
        [entry(raw, "arm64", "v8", media), entry(b"other", "amd64", media=media)], index_type
    )
    fetcher = Fetcher(root, raw)
    result = resolve(fetcher, Platform(os="linux", architecture="arm64"))
    assert result.reference.digest == digest(root)
    assert result.manifest_digest == digest(raw)
    assert result.platform == Platform(os="linux", architecture="arm64", variant="v8")
    assert result.manifest.layers[0].digest == digest(b"compressed layer")
    assert fetcher.calls == [
        (digest(root), ManifestLimits().max_metadata_bytes),
        (digest(raw), len(raw)),
    ]


def test_explicit_variant_disambiguates() -> None:
    raw = encode(manifest())
    fetcher = Fetcher(index([entry(b"other", "arm", "v6"), entry(raw, "arm", "v7")]), raw)
    assert resolve(
        fetcher, Platform(os="linux", architecture="arm", variant="v7")
    ).manifest_digest == digest(raw)


@pytest.mark.parametrize(
    ("platform", "error"),
    [
        (None, "platform_required"),
        (Platform(os="linux", architecture="amd64"), "platform_not_found"),
        (Platform(os="windows", architecture="arm"), "platform_not_found"),
        (Platform(os="linux", architecture="arm", variant="v8"), "platform_not_found"),
        (Platform(os="linux", architecture="arm"), "platform_ambiguous"),
    ],
)
def test_platform_failure_reads_only_index(platform: Platform | None, error: str) -> None:
    fetcher = Fetcher(index([entry(b"a", "arm", "v6"), entry(b"b", "arm", "v7")]))
    with pytest.raises(ManifestError, match=error):
        resolve(fetcher, platform)
    assert len(fetcher.calls) == 1


@pytest.mark.parametrize(
    ("child", "error"), [(b"other", "manifest_digest_mismatch"), (b"xx", "manifest_size_mismatch")]
)
def test_child_is_verified_independently(child: bytes, error: str) -> None:
    fetcher = Fetcher(index([entry(b"first", "amd64")]), child)
    with pytest.raises(ManifestError, match=error):
        resolve(fetcher, Platform(os="linux", architecture="amd64"))


def test_direct_manifest_has_no_attested_platform() -> None:
    raw = encode(manifest())
    fetcher = Fetcher(raw)
    result = resolve(fetcher, None)
    assert result.manifest_digest == digest(raw) and result.platform is None
    assert len(fetcher.calls) == 1
    with pytest.raises(ManifestError, match="manifest_digest_mismatch"):
        validate_image_manifest(raw + b" ", digest(raw))


def test_wrong_index_digest_stops_before_child_read() -> None:
    root = index([entry(b"child", "arm64")])
    fetcher = Fetcher(root + b" ")
    request = RegistryImageRequest(
        project_id="alpha",
        reference="registry.example/team/service@" + digest(root),
        platform=Platform(os="linux", architecture="arm64"),
    )
    with pytest.raises(ManifestError, match="manifest_digest_mismatch"):
        asyncio.run(resolve_manifest(request, [GRANT], fetcher))
    assert len(fetcher.calls) == 1


def test_fetch_failure_discards_transport_details() -> None:
    class Unavailable:
        async def read_manifest(
            self, target: AuthorizedReference, digest: str, *, max_bytes: int
        ) -> ManifestContent:
            raise OSError("private_transport_details")

    request = RegistryImageRequest(
        project_id="alpha", reference="registry.example/team/service@" + digest(b"root")
    )
    with pytest.raises(RegistryError, match=r"^registry_unavailable$") as exc:
        asyncio.run(resolve_manifest(request, [GRANT], Unavailable()))
    assert "private" not in repr(exc.value)
    assert exc.value.__context__ is None


@pytest.mark.parametrize(
    ("changes", "limits", "error"),
    [
        (
            {"layers": [descriptor(OCI_LAYER, b"x") | {"urls": ["https://other.invalid/private"]}]},
            ManifestLimits(),
            "external_descriptor_url",
        ),
        ({"config": descriptor("text/plain", b"data")}, ManifestLimits(), "unsupported_media_type"),
        (
            {"layers": [descriptor(OCI_LAYER, b"layer")]},
            ManifestLimits(max_layer_bytes=4),
            "descriptor_size_limit",
        ),
        (
            {"layers": [descriptor(OCI_LAYER, b"one"), descriptor(OCI_LAYER, b"two")]},
            ManifestLimits(max_total_layer_bytes=5),
            "total_layer_size_limit",
        ),
        ({}, ManifestLimits(max_descriptors=1), "descriptor_count_limit"),
        ({}, ManifestLimits(max_metadata_bytes=8), "metadata_size_limit"),
        ({"schemaVersion": 2.0}, ManifestLimits(), "invalid_manifest"),
    ],
)
def test_image_limits_and_descriptor_types(
    changes: dict[str, object], limits: ManifestLimits, error: str
) -> None:
    raw = encode(manifest() | changes)
    with pytest.raises(ManifestError, match=error):
        validate_image_manifest(raw, digest(raw), limits=limits)


@pytest.mark.parametrize(
    ("extra", "error"),
    [
        ({"urls": ["https://elsewhere.invalid"]}, "external_descriptor_url"),
        ({"size": 5_000_000}, "descriptor_size_limit"),
        ({"mediaType": "application/xml"}, "unsupported_media_type"),
    ],
)
def test_unselected_descriptor_is_checked_before_child_read(
    extra: dict[str, object], error: str
) -> None:
    fetcher = Fetcher(index([entry(b"a", "amd64"), entry(b"b", "arm") | extra]))
    with pytest.raises(ManifestError, match=error):
        resolve(fetcher, Platform(os="linux", architecture="amd64"))
    assert len(fetcher.calls) == 1
