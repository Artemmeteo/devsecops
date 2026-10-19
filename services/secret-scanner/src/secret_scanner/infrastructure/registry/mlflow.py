import hashlib
import os
from pathlib import Path
from tempfile import mkdtemp
from urllib.parse import urlsplit

from pydantic import TypeAdapter

from secret_scanner.application.errors import RegistryError
from secret_scanner.application.ports.registry import DownloadedBundle, ResolvedModel
from secret_scanner.domain.base import Identifier
from secret_scanner.domain.bundle import BundleManifest
from secret_scanner.domain.models import ModelIdentity


def use_artifact_proxy() -> None:
    os.environ.setdefault("MLFLOW_ENABLE_PROXY_MULTIPART_DOWNLOAD", "false")
    os.environ.setdefault("MLFLOW_ENABLE_PROXY_MULTIPART_UPLOAD", "false")


def validate_tracking_uri(uri: str) -> str:
    parsed = urlsplit(uri)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise ValueError("invalid_tracking_uri")
    return uri.rstrip("/")


class MlflowModelRegistry:
    def __init__(self, tracking_uri: str) -> None:
        from mlflow import MlflowClient

        uri = validate_tracking_uri(tracking_uri)
        self._client = MlflowClient(tracking_uri=uri, registry_uri=uri)

    def resolve(
        self, name: str, *, version: str | None = None, alias: str | None = None
    ) -> ResolvedModel:
        try:
            result = self._resolve(name, version=version, alias=alias)
        except Exception:  # noqa: BLE001
            raise RegistryError from None
        return result

    def _resolve(
        self, name: str, *, version: str | None = None, alias: str | None = None
    ) -> ResolvedModel:
        TypeAdapter(Identifier).validate_python(name)
        if (version is None) == (alias is None):
            raise RegistryError
        if version is not None:
            if not version.isascii() or not version.isdecimal() or int(version) < 1:
                raise RegistryError
            record = self._client.get_model_version(name, version)
        else:
            alias = TypeAdapter(Identifier).validate_python(alias)
            record = self._client.get_model_version_by_alias(name, alias)
        if record.status != "READY" or record.name != name:
            raise RegistryError
        if version is not None and str(record.version) != version:
            raise RegistryError
        if record.run_id is None or record.source is None:
            raise RegistryError
        artifact_uri = self._client.get_run(record.run_id).info.artifact_uri
        if artifact_uri is None:
            raise RegistryError
        prefix = artifact_uri.rstrip("/") + "/"
        source = record.source
        runs_prefix = f"runs:/{record.run_id}/"
        artifact_root = urlsplit(prefix)
        if (
            artifact_root.scheme != "mlflow-artifacts"
            or artifact_root.netloc
            or artifact_root.query
            or artifact_root.fragment
        ):
            raise RegistryError
        if source.startswith(prefix):
            path = source[len(prefix) :]
        elif source.startswith(runs_prefix):
            path = source[len(runs_prefix) :]
        else:
            raise RegistryError
        return ResolvedModel(
            identity=ModelIdentity(
                name=name,
                version=str(record.version),
                run_id=record.run_id,
                bundle_sha256=getattr(record, "tags", {}).get("manifest_sha256"),
            ),
            artifact_path=path,
        )


class MlflowModelLoader:
    def __init__(self, tracking_uri: str) -> None:
        self._uri = validate_tracking_uri(tracking_uri)
        from mlflow import MlflowClient

        self._client = MlflowClient(tracking_uri=self._uri, registry_uri=self._uri)

    def download(self, model: ResolvedModel, destination: Path) -> DownloadedBundle:
        try:
            result = self._download(model, destination)
        except Exception:  # noqa: BLE001
            raise RegistryError from None
        return result

    def _download(self, model: ResolvedModel, destination: Path) -> DownloadedBundle:
        pinned = MlflowModelRegistry(self._uri).resolve(
            model.identity.name, version=model.identity.version
        )
        if (
            pinned.identity.run_id != model.identity.run_id
            or pinned.artifact_path != model.artifact_path
        ):
            raise RegistryError
        destination.mkdir(parents=True, exist_ok=True)
        staging = Path(mkdtemp(prefix="bundle-", dir=destination)).resolve()
        directory = Path(
            self._client.download_artifacts(
                model.identity.run_id,
                model.artifact_path,
                str(staging),
            )
        )
        if directory.is_symlink() or not directory.resolve().is_relative_to(staging):
            raise RegistryError
        manifest_path = directory / "manifest.json"
        if manifest_path.is_symlink() or manifest_path.stat().st_size > 1_048_576:
            raise RegistryError
        payload = manifest_path.read_bytes()
        checksum = hashlib.sha256(payload).hexdigest()
        if model.identity.bundle_sha256 is not None and model.identity.bundle_sha256 != checksum:
            raise RegistryError
        manifest = BundleManifest.model_validate_json(payload)
        if manifest.provenance.training_run_id != model.identity.run_id:
            raise RegistryError
        from secret_scanner.infrastructure.ml.integrity import verify_files

        verify_files(directory, manifest)
        identity = ModelIdentity(**{**model.identity.model_dump(), "bundle_sha256": checksum})
        return DownloadedBundle(identity=identity, directory=directory, manifest=manifest)
