import pytest
from pydantic import TypeAdapter, ValidationError

from agenticsec.project_inputs.models import OciImageRef
from agenticsec.project_runs.targets import (
    AnalyzerTarget,
    OciImageTarget,
    OciPlatform,
    SbomTarget,
    SourceTreeTarget,
    target_id,
)

_IMAGE = OciImageRef(reference="registry.example/team/app@sha256:" + "b" * 64)


@pytest.fixture
def target_adapter() -> TypeAdapter[AnalyzerTarget]:
    return TypeAdapter(AnalyzerTarget)


@pytest.mark.parametrize(
    "target",
    [
        SourceTreeTarget(),
        SourceTreeTarget(root="services/пример"),
        SbomTarget(blob_sha256="a" * 64, media_type="application/spdx+json"),
        OciImageTarget(
            image=_IMAGE, platform=OciPlatform(os="linux", architecture="arm64", variant="v8.1")
        ),
    ],
    ids=["whole-tree", "subdirectory", "sbom", "oci-image"],
)
def test_analyzer_target_json_round_trip(
    target_adapter: TypeAdapter[AnalyzerTarget], target: AnalyzerTarget
) -> None:
    restored = target_adapter.validate_json(target_adapter.dump_json(target))
    assert restored == target
    assert target_id(restored) == target_id(target)


def test_target_id_matches_version_one_with_explicit_nulls(
    target_adapter: TypeAdapter[AnalyzerTarget],
) -> None:
    implicit_variant = OciImageTarget(
        image=_IMAGE, platform=OciPlatform(os="linux", architecture="arm64")
    )
    explicit_variant = target_adapter.validate_python(
        {
            "platform": {"variant": None, "os": "linux", "architecture": "arm64"},
            "image": {"reference": _IMAGE.reference},
            "kind": "oci_image",
        }
    )
    assert target_id(implicit_variant) == target_id(explicit_variant)
    assert target_id(implicit_variant) == (
        "963a3c190b8dcc8b47d90270504c0a3b5112f8e3e06d7196c50a91091f4dd329"
    )
    assert target_id(SourceTreeTarget()) == target_id(SourceTreeTarget(root=None))


def test_source_tree_target_id_changes_with_subdirectory() -> None:
    assert len({target_id(SourceTreeTarget(root=root)) for root in (None, "src", "src/app")}) == 3


def test_sbom_target_id_changes_with_blob_digest() -> None:
    first = SbomTarget(blob_sha256="a" * 64, media_type="application/spdx+json")
    second = SbomTarget(blob_sha256="b" * 64, media_type=first.media_type)
    assert target_id(first) != target_id(second)


@pytest.mark.parametrize(
    "other_platform",
    [
        OciPlatform(os="windows", architecture="arm64"),
        OciPlatform(os="linux", architecture="amd64"),
        OciPlatform(os="linux", architecture="arm64", variant="v8"),
    ],
    ids=["os", "architecture", "variant"],
)
def test_oci_image_target_id_changes_with_platform(other_platform: OciPlatform) -> None:
    first = OciImageTarget(image=_IMAGE, platform=OciPlatform(os="linux", architecture="arm64"))
    second = OciImageTarget(image=_IMAGE, platform=other_platform)
    assert target_id(first) != target_id(second)


@pytest.mark.parametrize("root", ["", "../app", "/app", "src/../app", "src\\app"])
def test_source_tree_target_rejects_unsafe_roots(root: str) -> None:
    with pytest.raises(ValidationError, match="invalid_relative_path"):
        SourceTreeTarget(root=root)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("os", "linux server"),
        ("architecture", "arm/64"),
        ("variant", "v\\8"),
        ("os", ".."),
        ("architecture", ""),
        ("variant", "v" * 33),
    ],
)
def test_oci_platform_rejects_invalid_identifiers(field: str, value: str) -> None:
    values = {"os": "linux", "architecture": "arm64", "variant": "v8"}
    values[field] = value
    with pytest.raises(ValidationError) as error:
        OciPlatform.model_validate(values)
    assert error.value.errors()[0]["loc"] == (field,)


def test_oci_image_target_rejects_tag_only_reference() -> None:
    with pytest.raises(ValidationError, match="invalid_image_reference"):
        OciImageTarget.model_validate(
            {
                "image": {"reference": "registry.example/team/app:latest"},
                "platform": {"os": "linux", "architecture": "arm64"},
            }
        )
