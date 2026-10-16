"""Registry resolves mutable aliases once; loader accepts only pinned versions."""

from pathlib import Path
from typing import Protocol

from pydantic import Field

from secret_scanner.domain.base import RelativePath, ValueModel
from secret_scanner.domain.bundle import BundleManifest
from secret_scanner.domain.models import ModelIdentity


class ResolvedModel(ValueModel):
    identity: ModelIdentity
    artifact_path: RelativePath = Field(repr=False)


class DownloadedBundle(ValueModel):
    identity: ModelIdentity
    directory: Path = Field(repr=False)
    manifest: BundleManifest


class ModelRegistry(Protocol):
    def resolve(
        self, name: str, *, version: str | None = None, alias: str | None = None
    ) -> ResolvedModel: ...


class ModelLoader(Protocol):
    def download(self, model: ResolvedModel, destination: Path) -> DownloadedBundle: ...
