"""Opt-in tests of the real bundle; no training or corpus reads in ordinary tests."""

import json
import os
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import SecretStr

from secret_scanner.domain.models import SourceFile
from secret_scanner.infrastructure.extraction.candidates import TextCandidateExtractor
from secret_scanner.infrastructure.extraction.features import HandcraftedFeatures

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not os.environ.get("SECRET_SCANNER_TEST_B0_BUNDLE"), reason="real B0 bundle not requested"
    ),
]


def test_native_roundtrip_and_config_integrity(tmp_path):
    pytest.importorskip("catboost")
    from secret_scanner.infrastructure.ml.b0 import load_bundle

    root = Path(os.environ["SECRET_SCANNER_TEST_B0_BUNDLE"])
    scorer, manifest = load_bundle(root)
    candidates = TextCandidateExtractor().extract(
        SourceFile(path="a.env", content=SecretStr('password="synthetic-only"\nTOKEN=abc'))
    )
    rows = HandcraftedFeatures().extract(candidates)
    before = scorer.score(candidates, rows)
    restored, _ = load_bundle(root)
    assert restored.score(candidates, rows) == before
    assert scorer.training_run_id == manifest.provenance.training_run_id
    assert scorer.bundle_sha256 is not None
    copied = tmp_path / "bundle"
    shutil.copytree(root, copied)
    (copied / "features.json").write_text("{}")
    with pytest.raises(ValueError, match="invalid_b0_bundle"):
        load_bundle(copied)


def test_pyfunc_loads_once_and_safe_error(monkeypatch):
    pytest.importorskip("mlflow.pyfunc")
    import secret_scanner.infrastructure.ml.pyfunc as adapter

    original = adapter.load_bundle
    loads = []

    def counted(path):
        loads.append(path)
        return original(path)

    monkeypatch.setattr(adapter, "load_bundle", counted)
    monkeypatch.setenv("SECRET_SCANNER_FINGERPRINT_KEY", "synthetic-key-for-local-tests-only-00000")
    wrapper = adapter.B0PythonModel()
    wrapper.load_context(
        SimpleNamespace(artifacts={"bundle": os.environ["SECRET_SCANNER_TEST_B0_BUNDLE"]})
    )
    request = json.dumps(
        {"request_id": "safe", "files": [{"path": "a.env", "content": 'password="synthetic"'}]}
    )
    for _ in range(2):
        result = wrapper.predict(None, {"request_json": [request]})
        assert "synthetic" not in json.dumps(result)
    assert len(loads) == 1
    with pytest.raises(ValueError, match="invalid_prediction_request") as error:
        wrapper.predict(None, {"request_json": ['{"sentinel-private-value":invalid}']})
    assert error.value.__suppress_context__
    assert "sentinel-private-value" not in str(error.value)
