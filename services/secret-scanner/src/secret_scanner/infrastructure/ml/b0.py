# ruff: noqa: TRY301
"""Native CatBoost bundle and scorer. Heavy imports occur only on explicit loading."""

import importlib.metadata
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import SecretStr

from secret_scanner.application.policies.redaction import Fingerprinter
from secret_scanner.application.use_cases.pipeline import CascadeBackend
from secret_scanner.domain.bundle import (
    BundleManifest,
    ClassMapping,
    Component,
    Dependency,
    Feature,
    Preprocessing,
    Provenance,
    Thresholds,
)
from secret_scanner.domain.models import (
    BackendIdentity,
    Candidate,
    CandidatePrediction,
    ClassProbability,
    ReasonCode,
    SecretType,
)
from secret_scanner.infrastructure.data.snapshot import sha
from secret_scanner.infrastructure.extraction.candidates import (
    EXTRACTOR_VERSION,
    RULES_VERSION,
    TextCandidateExtractor,
)
from secret_scanner.infrastructure.extraction.features import (
    FEATURE_ORDER,
    FEATURE_VERSION,
    HandcraftedFeatures,
)
from secret_scanner.infrastructure.extraction.rules import BYPASS_ALLOWLIST, StructuralBypass

PREPROCESSING = Preprocessing(
    version="canonical-2.1",
    unicode_normalization="none",
    newline_normalization="none",
    max_context_codepoints=2048,
    truncation="head",
)


class B0Scorer:
    def __init__(
        self,
        model: Any,  # noqa: ANN401 - optional CatBoost object
        thresholds: Thresholds,
        class_order: tuple[ClassMapping, ...],
    ) -> None:
        self.model = model
        self.thresholds = thresholds
        self.class_order = class_order
        self.bundle_sha256: str | None = None
        self.training_run_id: str | None = None

    def probabilities(self, features: tuple[tuple[float, ...], ...]) -> list[float]:
        if not features:
            return []
        rows = self.model.predict_proba(list(features), thread_count=2)
        return [
            float(
                sum(
                    value
                    for value, mapping in zip(row, self.class_order, strict=True)
                    if mapping.secret_type != SecretType.non_secret
                )
            )
            for row in rows
        ]

    def score(
        self,
        candidates: tuple[Candidate, ...],
        features: tuple[tuple[float, ...], ...],
        embeddings: tuple[tuple[float, ...], ...] | None = None,
    ) -> tuple[CandidatePrediction, ...]:
        if (
            embeddings is not None
            or len(candidates) != len(features)
            or any(len(row) != len(FEATURE_ORDER) for row in features)
        ):
            raise ValueError("invalid_b0_shape")
        probabilities = self.probabilities(features)
        return tuple(
            CandidatePrediction(
                candidate_id=c.candidate_id,
                decision="secret"
                if p >= self.thresholds.secret_min
                else "non_secret"
                if p <= self.thresholds.non_secret_max
                else "needs_review",
                probabilities=(
                    ClassProbability(secret_type=SecretType.non_secret, probability=1 - p),
                    ClassProbability(secret_type=SecretType.other_secret, probability=p),
                ),
                reason_codes=(
                    ReasonCode.uncertain
                    if self.thresholds.non_secret_max < p < self.thresholds.secret_min
                    else ReasonCode.model_threshold,
                ),
            )
            for c, p in zip(candidates, probabilities, strict=True)
        )


def save_bundle(
    directory: Path, scorer: B0Scorer, run_id: str, digest: str, git_commit: str, lock: Path
) -> BundleManifest:
    directory.mkdir(parents=True, exist_ok=False)
    scorer.model.save_model(str(directory / "model.cbm"))
    configs = {
        "extractor.json": {
            "version": EXTRACTOR_VERSION,
            "preprocessing": PREPROCESSING.model_dump(),
        },
        "features.json": {"version": FEATURE_VERSION, "order": list(FEATURE_ORDER)},
        "rules.json": {
            "version": RULES_VERSION,
            "bypass_enabled": True,
            "allowlist": list(BYPASS_ALLOWLIST),
        },
        "labels.json": {"version": "labels-2.1", "task": "binary", "unknown_positive_type": True},
    }
    for name, value in configs.items():
        (directory / name).write_text(json.dumps(value, sort_keys=True))
    (directory / "dependencies.lock").write_bytes(lock.read_bytes())
    role: dict[str, Literal["scorer", "extractor", "features", "rules"]] = {
        "model.cbm": "scorer",
        "extractor.json": "extractor",
        "features.json": "features",
        "rules.json": "rules",
        "labels.json": "scorer",
        "dependencies.lock": "scorer",
    }
    manifest = BundleManifest(
        schema_version="1.0",
        pipeline_kind="b0",
        components=tuple(
            Component(
                role=role[p.name],
                path=p.name,
                sha256=sha(p),
                format="catboost-cbm"
                if p.suffix == ".cbm"
                else "uv-lock"
                if p.suffix == ".lock"
                else "json",
            )
            for p in sorted(directory.iterdir())
        ),
        feature_schema_version=FEATURE_VERSION,
        feature_order=tuple(Feature(name=n, dtype="float64") for n in FEATURE_ORDER),
        class_order=scorer.class_order,
        thresholds=scorer.thresholds,
        extractor_version=EXTRACTOR_VERSION,
        rules_version=RULES_VERSION,
        preprocessing=PREPROCESSING,
        dependencies=tuple(
            Dependency(name=name, version=importlib.metadata.version(name))
            for name in (
                "catboost",
                "numpy",
                "pydantic",
                "cryptography",
                "mlflow",
            )
        ),
        provenance=Provenance(
            created_at=datetime.now(UTC),
            git_commit=git_commit,
            training_run_id=run_id,
            dataset_fingerprints=(digest,),
            dependency_lock_sha256=sha(lock),
        ),
    )
    (directory / "manifest.json").write_text(manifest.model_dump_json(indent=2))
    return manifest


def load_bundle(directory: Path) -> tuple[B0Scorer, BundleManifest]:
    try:
        manifest = BundleManifest.model_validate_json((directory / "manifest.json").read_bytes())
        allowed = {c.path for c in manifest.components} | {"manifest.json"}
        if allowed != {
            "model.cbm",
            "extractor.json",
            "features.json",
            "rules.json",
            "labels.json",
            "dependencies.lock",
            "manifest.json",
        }:
            raise ValueError("bundle_component_set")
        if directory.is_symlink() or (directory / "manifest.json").is_symlink():
            raise ValueError("bundle_symlink")
        if any(
            p.is_symlink() or (p.is_file() and p.relative_to(directory).as_posix() not in allowed)
            for p in directory.rglob("*")
        ):
            raise ValueError("invalid_bundle_files")
        for component in manifest.components:
            if (
                not (directory / component.path).resolve().is_relative_to(directory.resolve())
                or sha(directory / component.path) != component.sha256
            ):
                raise ValueError("bundle_checksum")
        expected_order = (
            ClassMapping(label="0", secret_type=SecretType.non_secret),
            ClassMapping(label="1", secret_type=SecretType.other_secret),
        )
        if (
            manifest.pipeline_kind != "b0"
            or tuple(f.name for f in manifest.feature_order) != FEATURE_ORDER
            or manifest.feature_schema_version != FEATURE_VERSION
            or manifest.extractor_version != EXTRACTOR_VERSION
            or manifest.rules_version != RULES_VERSION
            or manifest.preprocessing != PREPROCESSING
            or manifest.class_order != expected_order
        ):
            raise ValueError("unsupported_bundle_config")
        if json.loads((directory / "features.json").read_text()) != {
            "version": FEATURE_VERSION,
            "order": list(FEATURE_ORDER),
        }:
            raise ValueError("feature_config_mismatch")
        if json.loads((directory / "rules.json").read_text()) != {
            "version": RULES_VERSION,
            "bypass_enabled": True,
            "allowlist": list(BYPASS_ALLOWLIST),
        }:
            raise ValueError("rules_config_mismatch")
        if json.loads((directory / "extractor.json").read_text()) != {
            "version": EXTRACTOR_VERSION,
            "preprocessing": PREPROCESSING.model_dump(),
        }:
            raise ValueError("extractor_config_mismatch")
        if json.loads((directory / "labels.json").read_text()) != {
            "version": "labels-2.1",
            "task": "binary",
            "unknown_positive_type": True,
        }:
            raise ValueError("label_config_mismatch")
        if sha(directory / "dependencies.lock") != manifest.provenance.dependency_lock_sha256:
            raise ValueError("dependency_lock_mismatch")
        if any(feature.dtype != "float64" for feature in manifest.feature_order):
            raise ValueError("unsupported_feature_dtype")
        for dep in manifest.dependencies:
            if importlib.metadata.version(dep.name) != dep.version:
                raise ValueError("dependency_mismatch")
        from catboost import CatBoostClassifier

        model = CatBoostClassifier()
        model.load_model(str(directory / "model.cbm"))
        if list(model.classes_) != [0, 1] or len(model.feature_names_) != len(FEATURE_ORDER):
            raise ValueError("model_schema_mismatch")
        scorer = B0Scorer(model, manifest.thresholds, manifest.class_order)
        scorer.bundle_sha256 = sha(directory / "manifest.json")
        scorer.training_run_id = manifest.provenance.training_run_id
        return scorer, manifest  # noqa: TRY300 - verified loader boundary
    except Exception:  # noqa: BLE001 - fixed boundary, no model/input/exception payload
        raise ValueError("invalid_b0_bundle") from None


def build_backend(
    scorer: B0Scorer, key: SecretStr, *, bypass_enabled: bool = True
) -> CascadeBackend:
    return CascadeBackend(
        TextCandidateExtractor(),
        HandcraftedFeatures(),
        scorer,
        StructuralBypass(),
        Fingerprinter(key, "b0-v1"),
        BackendIdentity(
            name="custom",
            version="b0-2.1",
            rules_version=RULES_VERSION,
            bundle_sha256=scorer.bundle_sha256,
            training_run_id=scorer.training_run_id,
        ),
        bypass_enabled=bypass_enabled,
    )
