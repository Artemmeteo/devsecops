import importlib.metadata
import json
from pathlib import Path

from secret_scanner.domain.bundle import BundleManifest, ClassMapping
from secret_scanner.domain.models import SecretType
from secret_scanner.infrastructure.data.snapshot import sha
from secret_scanner.infrastructure.extraction.candidates import EXTRACTOR_VERSION, RULES_VERSION
from secret_scanner.infrastructure.extraction.features import FEATURE_ORDER, FEATURE_VERSION
from secret_scanner.infrastructure.extraction.public_rules import PUBLIC_RULES_SHA256
from secret_scanner.infrastructure.ml.b0 import PREPROCESSING, B0Scorer
from secret_scanner.infrastructure.ml.integrity import verify_files

CLASS_ORDER = (
    ClassMapping(label="0", secret_type=SecretType.non_secret),
    ClassMapping(label="1", secret_type=SecretType.credential),
)


def verify(directory: Path) -> BundleManifest:
    if directory.is_symlink() or (directory / "manifest.json").is_symlink():
        raise ValueError("bundle_symlink")
    manifest = BundleManifest.model_validate_json((directory / "manifest.json").read_bytes())
    if manifest.variant is None or manifest.label_schema != "binary-credential-v1":
        raise ValueError("binary_bundle_required")
    verify_files(directory, manifest)
    if (
        manifest.class_order != CLASS_ORDER
        or any(feature.dtype != "float64" for feature in manifest.feature_order)
        or tuple(f.name for f in manifest.feature_order) != FEATURE_ORDER
        or manifest.feature_schema_version != FEATURE_VERSION
        or manifest.extractor_version != EXTRACTOR_VERSION
        or manifest.rules_version != RULES_VERSION
        or manifest.preprocessing != PREPROCESSING
    ):
        raise ValueError("incompatible_bundle")
    from secret_scanner.infrastructure.extraction.rules import BYPASS_ALLOWLIST

    if sha(directory / "public_rules.json") != PUBLIC_RULES_SHA256:
        raise ValueError("public_rules_config_mismatch")
    if json.loads((directory / "features.json").read_text()) != {
        "version": FEATURE_VERSION,
        "order": list(FEATURE_ORDER),
    }:
        raise ValueError("feature_config_mismatch")
    rules = json.loads((directory / "rules.json").read_text())
    if rules != {
        "version": RULES_VERSION,
        "allowlist": list(BYPASS_ALLOWLIST),
        "bypass_enabled": True,
        "public_rules_sha256": PUBLIC_RULES_SHA256,
    }:
        raise ValueError("rules_config_mismatch")
    if json.loads((directory / "extractor.json").read_text()) != {
        "version": EXTRACTOR_VERSION,
        "preprocessing": PREPROCESSING.model_dump(),
    }:
        raise ValueError("extractor_config_mismatch")
    if json.loads((directory / "labels.json").read_text()) != {
        "version": "labels-3.1",
        "task": "binary",
        "unknown_positive_type": True,
    }:
        raise ValueError("label_config_mismatch")
    if sha(directory / "dependencies.lock") != manifest.provenance.dependency_lock_sha256:
        raise ValueError("bundle_lock_mismatch")
    for d in manifest.dependencies:
        if importlib.metadata.version(d.name) != d.version:
            raise ValueError("bundle_dependency_mismatch")
    return manifest


def load(directory: Path) -> tuple[B0Scorer, BundleManifest]:
    from catboost import CatBoostClassifier

    manifest = verify(directory)
    model = CatBoostClassifier()
    model.load_model(str(directory / "model.cbm"))
    if list(model.classes_) != [0, 1] or len(model.feature_names_) != len(FEATURE_ORDER):
        raise ValueError("model_class_or_feature_order")
    scorer = B0Scorer(model, manifest.thresholds, manifest.class_order)
    scorer.bundle_sha256 = sha(directory / "manifest.json")
    scorer.training_run_id = manifest.provenance.training_run_id
    return scorer, manifest
