import hashlib
import importlib
import json
import shutil
from pathlib import Path

import pytest

from secret_scanner.infrastructure.ml.embeddings import fetch_embeddings

RUN_ID = "a" * 32


@pytest.fixture
def remote(monkeypatch, tmp_path):
    store = tmp_path / "remote"
    store.mkdir()
    digests = {}
    for split in ("train", "validation"):
        payload = f"inert {split} embeddings".encode()
        (store / f"E0-{split}.npz").write_bytes(payload)
        digests[split] = hashlib.sha256(payload).hexdigest()

    def download(artifact_uri, dst_path, tracking_uri):
        target = Path(dst_path) / Path(artifact_uri).name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(store / target.name, target)
        return str(target)

    artifacts = importlib.import_module("mlflow.artifacts")
    monkeypatch.setattr(artifacts, "download_artifacts", download)
    root = tmp_path / "root"
    root.mkdir()
    reference = {
        "variant": "E0",
        "run_id": RUN_ID,
        "embeddings_uri": f"runs:/{RUN_ID}/embeddings",
        "sha256": digests,
    }
    (root / "E0-embeddings.json").write_text(json.dumps(reference))
    return root, store, reference


def test_fetch_downloads_and_verifies_embeddings(remote):
    root, _, reference = remote
    fetched, paths = fetch_embeddings(root, "E0", "http://localhost:5001")
    assert fetched == reference
    assert set(paths) == {"train", "validation"}
    assert all(path.is_relative_to(root / "embeddings-cache" / RUN_ID) for path in paths.values())


def test_fetch_rejects_changed_embeddings(remote):
    root, store, _ = remote
    (store / "E0-train.npz").write_bytes(b"tampered")
    with pytest.raises(ValueError, match="embeddings_digest_mismatch"):
        fetch_embeddings(root, "E0", "http://localhost:5001")


@pytest.mark.parametrize(
    ("field", "value"),
    [("embeddings_uri", "https://untrusted.invalid/embeddings"), ("variant", "E1")],
)
def test_fetch_rejects_foreign_reference(remote, field, value):
    root, _, reference = remote
    (root / "E0-embeddings.json").write_text(json.dumps({**reference, field: value}))
    with pytest.raises(ValueError):
        fetch_embeddings(root, "E0", "http://localhost:5001")
