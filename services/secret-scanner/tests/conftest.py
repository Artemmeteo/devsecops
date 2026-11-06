from datetime import UTC, datetime
from hashlib import sha256

import pytest

from secret_scanner.domain.bundle import BundleManifest


@pytest.fixture
def manifest_data():
    return {
        "schema_version": "1.0",
        "pipeline_kind": "b0",
        "components": [
            {
                "role": "extractor",
                "path": "extractor.txt",
                "sha256": sha256(b"inert test fixture").hexdigest(),
                "format": "text",
            },
            {
                "role": "scorer",
                "path": "scorer.txt",
                "sha256": sha256(b"inert test fixture").hexdigest(),
                "format": "text",
            },
        ],
        "feature_schema_version": "v1",
        "feature_order": [],
        "class_order": [
            {"label": "negative", "secret_type": "non_secret"},
            {"label": "positive", "secret_type": "other_secret"},
        ],
        "thresholds": {"non_secret_max": 0.2, "secret_min": 0.8},
        "extractor_version": "fixture-v1",
        "rules_version": "fixture-v1",
        "preprocessing": {
            "version": "v1",
            "unicode_normalization": "none",
            "newline_normalization": "none",
            "max_context_codepoints": 256,
            "truncation": "center_candidate",
        },
        "dependencies": [{"name": "pydantic", "version": "2.12.0"}],
        "provenance": {
            "created_at": datetime(2026, 10, 16, tzinfo=UTC).isoformat(),
            "git_commit": "a" * 40,
            "training_run_id": "b" * 32,
            "dataset_fingerprints": ["c" * 64],
            "dependency_lock_sha256": "d" * 64,
        },
    }


@pytest.fixture
def manifest(manifest_data):
    return BundleManifest.model_validate(manifest_data)
