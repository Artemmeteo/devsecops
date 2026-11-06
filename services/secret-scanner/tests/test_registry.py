import hashlib
import importlib
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from secret_scanner.application.errors import RegistryError
from secret_scanner.infrastructure.registry.mlflow import MlflowModelLoader, MlflowModelRegistry

MODEL_ID = "m-" + "a" * 32


@pytest.fixture
def registry_client(monkeypatch, tmp_path, manifest):
    record = SimpleNamespace(
        name="fixture",
        version="1",
        status="READY",
        run_id=manifest.provenance.training_run_id,
        model_id=None,
        source=f"models:/{MODEL_ID}",
        tags={"manifest_sha256": hashlib.sha256(manifest.model_dump_json().encode()).hexdigest()},
    )
    logged = SimpleNamespace(
        source_run_id=manifest.provenance.training_run_id,
        artifact_location=f"mlflow-artifacts:/1/models/{MODEL_ID}/artifacts",
    )

    def download(artifact_uri, dst_path, tracking_uri):
        directory = Path(dst_path) / Path(urlsplit(artifact_uri).path).name
        directory.mkdir(parents=True)
        (directory / "manifest.json").write_text(manifest.model_dump_json())
        for part in manifest.components:
            (directory / part.path).write_bytes(b"inert test fixture")
        return str(directory)

    def get_logged_model(model_id):
        if model_id != MODEL_ID:
            raise LookupError(model_id)
        return logged

    client = SimpleNamespace(
        get_model_version=lambda *_: record,
        get_model_version_by_alias=lambda *_: record,
        get_logged_model=get_logged_model,
    )
    mlflow = importlib.import_module("mlflow")
    artifacts = importlib.import_module("mlflow.artifacts")
    monkeypatch.setattr(mlflow, "MlflowClient", lambda **_: client)
    monkeypatch.setattr(artifacts, "download_artifacts", download)
    return client, record, logged


def test_pinned_registry_download_verifies_manifest_and_checksums(registry_client, tmp_path):
    registry = MlflowModelRegistry("http://localhost:5001")
    resolved = registry.resolve("fixture", alias="champion")
    location = f"mlflow-artifacts:/1/models/{MODEL_ID}/artifacts"
    assert resolved.artifact_uri == location + "/artifacts/bundle"
    bundle = MlflowModelLoader("http://localhost:5001").download(resolved, tmp_path)
    assert bundle.identity.version == "1"
    assert bundle.identity.bundle_sha256 is not None
    assert bundle.manifest.pipeline_kind == "b0"


def test_no_latest_guess_or_arbitrary_download_source(registry_client):
    _, record, _ = registry_client
    registry = MlflowModelRegistry("http://localhost:5001")
    for kwargs in ({}, {"alias": "champion", "version": "1"}, {"version": "latest"}):
        with pytest.raises(RegistryError):
            registry.resolve("fixture", **kwargs)
    record.source = "https://untrusted.invalid/model"
    with pytest.raises(RegistryError, match=r"^registry_unavailable_or_invalid_bundle$"):
        registry.resolve("fixture", version="1")


@pytest.mark.parametrize(
    "mutation", ["other_model", "other_run", "legacy_run_source", "mismatched_model_id"]
)
def test_registry_requires_the_version_logged_model(registry_client, mutation):
    _, record, logged = registry_client
    if mutation == "other_model":
        record.source = "models:/m-" + "b" * 32
    elif mutation == "other_run":
        logged.source_run_id = "c" * 32
    elif mutation == "legacy_run_source":
        record.source = f"runs:/{record.run_id}/bundle"
    else:
        record.model_id = "m-" + "b" * 32
    with pytest.raises(RegistryError):
        MlflowModelRegistry("http://localhost:5001").resolve("fixture", version="1")


@pytest.mark.parametrize(
    "mutation", ["corruption", "symlink", "wrong_hash", "changed_version", "unlisted_file"]
)
def test_loader_fails_closed(registry_client, monkeypatch, tmp_path, mutation):
    _, record, logged = registry_client
    resolved = MlflowModelRegistry("http://localhost:5001").resolve("fixture", version="1")
    artifacts = importlib.import_module("mlflow.artifacts")
    original = artifacts.download_artifacts

    def download(**kwargs):
        directory = Path(original(**kwargs))
        part = directory / "scorer.txt"
        if mutation == "corruption":
            part.write_bytes(b"tampered")
        elif mutation == "unlisted_file":
            (directory / "unlisted.txt").write_bytes(b"not in manifest")
        elif mutation == "symlink":
            part.unlink()
            part.symlink_to(directory / "extractor.txt")
        return str(directory)

    monkeypatch.setattr(artifacts, "download_artifacts", download)
    if mutation == "wrong_hash":
        identity = resolved.identity.model_copy(update={"bundle_sha256": "f" * 64})
        resolved = resolved.model_copy(update={"identity": identity})
    if mutation == "changed_version":
        record.run_id = "c" * 32
        logged.source_run_id = "c" * 32
    with pytest.raises(RegistryError):
        MlflowModelLoader("http://localhost:5001").download(resolved, tmp_path)


def test_registry_rejects_artifact_proxy_on_another_host(registry_client):
    _, _, logged = registry_client
    logged.artifact_location = f"mlflow-artifacts://untrusted.invalid/models/{MODEL_ID}/artifacts"
    with pytest.raises(RegistryError):
        MlflowModelRegistry("http://localhost:5001").resolve("fixture", version="1")


def test_registry_pins_metadata_manifest_digest(registry_client, tmp_path, manifest):
    import hashlib

    _, record, _ = registry_client
    expected = hashlib.sha256(manifest.model_dump_json().encode()).hexdigest()
    record.tags = {"manifest_sha256": expected}
    registry = MlflowModelRegistry("http://localhost:5001")
    resolved = registry.resolve("fixture", version="1")
    assert resolved.identity.bundle_sha256 == expected
    assert MlflowModelLoader("http://localhost:5001").download(resolved, tmp_path)
    record.tags["manifest_sha256"] = "f" * 64
    mismatched = registry.resolve("fixture", version="1")
    with pytest.raises(RegistryError):
        MlflowModelLoader("http://localhost:5001").download(mismatched, tmp_path)
