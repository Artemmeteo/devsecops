import importlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from secret_scanner.application.errors import RegistryError
from secret_scanner.infrastructure.registry.mlflow import MlflowModelLoader, MlflowModelRegistry


@pytest.fixture
def registry_client(monkeypatch, tmp_path, manifest):
    record = SimpleNamespace(
        name="fixture",
        version="1",
        status="READY",
        run_id=manifest.provenance.training_run_id,
        source="mlflow-artifacts:/1/run/artifacts/bundle",
    )
    run = SimpleNamespace(info=SimpleNamespace(artifact_uri="mlflow-artifacts:/1/run/artifacts"))

    def download(run_id, artifact_path, destination):
        directory = Path(destination) / artifact_path
        directory.mkdir(parents=True)
        (directory / "manifest.json").write_text(manifest.model_dump_json())
        for part in manifest.components:
            (directory / part.path).write_bytes(b"inert test fixture")
        return str(directory)

    client = SimpleNamespace(
        get_model_version=lambda *_: record,
        get_model_version_by_alias=lambda *_: record,
        get_run=lambda _: run,
        download_artifacts=download,
    )
    mlflow = importlib.import_module("mlflow")
    monkeypatch.setattr(mlflow, "MlflowClient", lambda **_: client)
    return client, record


def test_pinned_registry_download_verifies_manifest_and_checksums(registry_client, tmp_path):
    registry = MlflowModelRegistry("http://localhost:5001")
    resolved = registry.resolve("fixture", alias="champion")
    bundle = MlflowModelLoader("http://localhost:5001").download(resolved, tmp_path)
    assert bundle.identity.version == "1"
    assert bundle.identity.bundle_sha256 is not None
    assert bundle.manifest.pipeline_kind == "b0"


def test_no_latest_guess_or_arbitrary_download_source(registry_client):
    _, record = registry_client
    registry = MlflowModelRegistry("http://localhost:5001")
    for kwargs in ({}, {"alias": "champion", "version": "1"}, {"version": "latest"}):
        with pytest.raises(RegistryError):
            registry.resolve("fixture", **kwargs)
    record.source = "https://untrusted.invalid/model"
    with pytest.raises(RegistryError, match=r"^registry_unavailable_or_invalid_bundle$"):
        registry.resolve("fixture", version="1")


@pytest.mark.parametrize(
    "mutation", ["corruption", "symlink", "wrong_hash", "changed_version", "unlisted_file"]
)
def test_loader_fails_closed(registry_client, tmp_path, mutation):
    client, record = registry_client
    resolved = MlflowModelRegistry("http://localhost:5001").resolve("fixture", version="1")
    original = client.download_artifacts

    def download(*args):
        directory = Path(original(*args))
        part = directory / "scorer.txt"
        if mutation == "corruption":
            part.write_bytes(b"tampered")
        elif mutation == "unlisted_file":
            (directory / "unlisted.txt").write_bytes(b"not in manifest")
        elif mutation == "symlink":
            part.unlink()
            part.symlink_to(directory / "extractor.txt")
        return str(directory)

    client.download_artifacts = download
    if mutation == "wrong_hash":
        identity = resolved.identity.model_copy(update={"bundle_sha256": "f" * 64})
        resolved = resolved.model_copy(update={"identity": identity})
    if mutation == "changed_version":
        record.run_id = "c" * 32
    with pytest.raises(RegistryError):
        MlflowModelLoader("http://localhost:5001").download(resolved, tmp_path)


def test_registry_rejects_artifact_proxy_on_another_host(registry_client):
    client, record = registry_client
    record.source = "mlflow-artifacts://untrusted.invalid/artifacts/bundle"
    client.get_run = lambda _: SimpleNamespace(
        info=SimpleNamespace(artifact_uri="mlflow-artifacts://untrusted.invalid/artifacts")
    )
    with pytest.raises(RegistryError):
        MlflowModelRegistry("http://localhost:5001").resolve("fixture", version="1")


def test_registry_pins_metadata_manifest_digest(registry_client, tmp_path, manifest):
    import hashlib

    _, record = registry_client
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
