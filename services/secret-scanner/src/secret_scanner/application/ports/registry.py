from pathlib import Path

from pydantic import Field

from secret_scanner.domain.base import ValueModel
from secret_scanner.domain.bundle import BundleManifest
from secret_scanner.domain.models import ModelIdentity


class ResolvedModel(ValueModel):
    identity: ModelIdentity
    artifact_uri: str = Field(repr=False)


class DownloadedBundle(ValueModel):
    identity: ModelIdentity
    directory: Path = Field(repr=False)
    manifest: BundleManifest
