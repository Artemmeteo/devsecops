import hashlib
import os
import re
from pathlib import Path
from tempfile import TemporaryDirectory, mkdtemp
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


def logged_model_id(tracking_uri: str, run_id: str, manifest_sha256: str) -> str:
    from mlflow import MlflowClient
    from mlflow.artifacts import download_artifacts

    uri = validate_tracking_uri(tracking_uri)
    client = MlflowClient(tracking_uri=uri)
    experiment_id = client.get_run(run_id).info.experiment_id
    for model in client.search_logged_models(
        [experiment_id], filter_string=f"source_run_id = '{run_id}'"
    ):
        with TemporaryDirectory() as workspace:
            remote = download_artifacts(
                artifact_uri=model.artifact_location.rstrip("/")
                + "/artifacts/bundle/manifest.json",
                dst_path=workspace,
                tracking_uri=uri,
            )
            if hashlib.sha256(Path(remote).read_bytes()).hexdigest() == manifest_sha256:
                return model.model_id
    raise ValueError("logged_model_required")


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
        source = re.fullmatch(r"models:/(m-[0-9a-f]{32})", record.source or "")
        if record.run_id is None or source is None:
            raise RegistryError
        if getattr(record, "model_id", None) not in {None, source.group(1)}:
            raise RegistryError
        logged = self._client.get_logged_model(source.group(1))
        location = urlsplit(logged.artifact_location)
        if (
            logged.source_run_id != record.run_id
            or location.scheme != "mlflow-artifacts"
            or location.netloc
            or location.query
            or location.fragment
        ):
            raise RegistryError
        manifest_sha256 = getattr(record, "tags", {}).get("manifest_sha256")
        if manifest_sha256 is None:
            raise RegistryError
        return ResolvedModel(
            identity=ModelIdentity(
                name=name,
                version=str(record.version),
                run_id=record.run_id,
                bundle_sha256=manifest_sha256,
            ),
            artifact_uri=logged.artifact_location.rstrip("/") + "/artifacts/bundle",
        )


class MlflowModelLoader:
    def __init__(self, tracking_uri: str) -> None:
        self._uri = validate_tracking_uri(tracking_uri)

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
            or pinned.artifact_uri != model.artifact_uri
        ):
            raise RegistryError
        destination.mkdir(parents=True, exist_ok=True)
        staging = Path(mkdtemp(prefix="bundle-", dir=destination)).resolve()
        from mlflow.artifacts import download_artifacts

        directory = Path(
            download_artifacts(
                artifact_uri=model.artifact_uri, dst_path=str(staging), tracking_uri=self._uri
            )
        )
        if directory.is_symlink() or not directory.resolve().is_relative_to(staging):
            raise RegistryError
        manifest_path = directory / "manifest.json"
        if manifest_path.is_symlink() or manifest_path.stat().st_size > 1_048_576:
            raise RegistryError
        payload = manifest_path.read_bytes()
        checksum = hashlib.sha256(payload).hexdigest()
        if model.identity.bundle_sha256 != checksum:
            raise RegistryError
        manifest = BundleManifest.model_validate_json(payload)
        if manifest.provenance.training_run_id != model.identity.run_id:
            raise RegistryError
        from secret_scanner.infrastructure.ml.integrity import verify_files

        verify_files(directory, manifest)
        identity = ModelIdentity(**{**model.identity.model_dump(), "bundle_sha256": checksum})
        return DownloadedBundle(identity=identity, directory=directory, manifest=manifest)
