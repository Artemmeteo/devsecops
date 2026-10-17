"""Explicit opt-in native and pyfunc hybrid checks. Never download weights."""

import os
from pathlib import Path

import pytest
from pydantic import SecretStr

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not os.getenv("SECRET_SCANNER_TEST_HYBRID_BUNDLE"), reason="hybrid bundle opt-in"
    ),
]


def test_offline_hybrid_prediction_and_serialized_head_order(monkeypatch):
    from secret_scanner.domain.models import SourceFile
    from secret_scanner.infrastructure.extraction.candidates import TextCandidateExtractor
    from secret_scanner.infrastructure.extraction.features import HandcraftedFeatures
    from secret_scanner.infrastructure.ml.bundles import CLASS_ORDER, load

    scorer, manifest = load(Path(os.environ["SECRET_SCANNER_TEST_HYBRID_BUNDLE"]))
    assert manifest.class_order == CLASS_ORDER and manifest.variant in {"E0", "E1"}
    candidates = TextCandidateExtractor().extract(
        SourceFile(path="fixture.env", content=SecretStr('password="SyntheticHeadParityValue"'))
    )
    features = HandcraftedFeatures().extract(candidates)
    vectors = scorer.encoder.encode(candidates)
    one = scorer.score(candidates, features, vectors)
    two = scorer.score(candidates, features)
    assert one == two
    assert [p.secret_type.value for p in one[0].probabilities] == ["non_secret", "credential"]
    scorer.encoder.close()
