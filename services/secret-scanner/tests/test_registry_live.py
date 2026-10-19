import os
from uuid import uuid4

import pytest
from mlflow import MlflowClient

from secret_scanner.infrastructure.registry.mlflow import MlflowModelLoader, MlflowModelRegistry


@pytest.mark.integration
@pytest.mark.skipif(
    not os.environ.get("SECRET_SCANNER_TEST_MLFLOW_URI"), reason="live MLflow opt-in"
)
def test_real_registry_alias_version_and_proxy_download(tmp_path, manifest):
    uri = os.environ["SECRET_SCANNER_TEST_MLFLOW_URI"]
    client = MlflowClient(tracking_uri=uri)
    name = "stage01-contract-fixture-" + uuid4().hex
    experiment = client.create_experiment(name)
    run_id = client.create_run(experiment).info.run_id
    manifest = manifest.model_copy(
        update={"provenance": manifest.provenance.model_copy(update={"training_run_id": run_id})}
    )
    bundle_dir = tmp_path / "fixture" / "artifacts" / "bundle"
    bundle_dir.mkdir(parents=True)
    (bundle_dir / "manifest.json").write_text(manifest.model_dump_json())
    for component in manifest.components:
        (bundle_dir / component.path).write_bytes(b"inert test fixture")
    model = client.create_logged_model(experiment, name="fixture", source_run_id=run_id)
    client.log_model_artifacts(model.model_id, str(tmp_path / "fixture"))
    client.finalize_logged_model(model.model_id, "READY")
    client.create_registered_model(
        name, description="Stage 1 contract fixture; NOT an inference model"
    )
    version = client.create_model_version(
        name, f"models:/{model.model_id}", run_id, model_id=model.model_id
    ).version
    client.set_registered_model_alias(name, "fixture", version)
    registry = MlflowModelRegistry(uri)
    resolved = registry.resolve(name, alias="fixture")
    assert resolved == registry.resolve(name, version=str(version))
    downloaded = MlflowModelLoader(uri).download(resolved, tmp_path / "download")
    assert downloaded.manifest == manifest
    assert downloaded.identity.bundle_sha256
    client.set_terminated(run_id)
