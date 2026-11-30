import json
from hashlib import sha256
from typing import Annotated, Literal

from pydantic import AfterValidator, Field

from agenticsec.project_inputs.models import (
    Digest,
    OciImageRef,
    OciPlatform,
    SbomMediaType,
    relative_path,
)

from .models import RunModel


class SourceTreeTarget(RunModel):
    kind: Literal["source_tree"] = "source_tree"
    root: Annotated[str, AfterValidator(relative_path)] | None = None


class SbomTarget(RunModel):
    kind: Literal["sbom"] = "sbom"
    blob_sha256: Digest
    media_type: SbomMediaType


class OciImageTarget(RunModel):
    kind: Literal["oci_image"] = "oci_image"
    image: OciImageRef
    platform: OciPlatform


AnalyzerTarget = Annotated[
    SourceTreeTarget | SbomTarget | OciImageTarget, Field(discriminator="kind")
]


def target_id(target: AnalyzerTarget) -> Digest:
    """Hash the versioned target JSON with sorted keys and explicit nulls."""
    payload = {
        "version": 1,
        "target": target.model_dump(
            mode="json",
            exclude_none=False,
            exclude_unset=False,
            exclude_defaults=False,
        ),
    }
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return sha256(canonical.encode("utf-8")).hexdigest()
