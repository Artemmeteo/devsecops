import importlib.metadata
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Literal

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
from secret_scanner.infrastructure.extraction.public_rules import (
    PUBLIC_RULES_PATH,
    PUBLIC_RULES_SHA256,
)
from secret_scanner.infrastructure.extraction.rules import BYPASS_ALLOWLIST, StructuralBypass

if TYPE_CHECKING:
    from catboost import CatBoostClassifier

    from secret_scanner.infrastructure.ml.bundles import Scorer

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
        model: CatBoostClassifier,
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
                    ClassProbability(secret_type=self.class_order[1].secret_type, probability=p),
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
            "public_rules_sha256": PUBLIC_RULES_SHA256,
        },
        "labels.json": {"version": "labels-3.1", "task": "binary", "unknown_positive_type": True},
    }
    for name, value in configs.items():
        (directory / name).write_text(json.dumps(value, sort_keys=True))
    (directory / "public_rules.json").write_bytes(PUBLIC_RULES_PATH.read_bytes())
    (directory / "Betterleaks-LICENSE").write_bytes(
        PUBLIC_RULES_PATH.with_name("Betterleaks-LICENSE").read_bytes()
    )
    (directory / "dependencies.lock").write_bytes(lock.read_bytes())
    role: dict[str, Literal["scorer", "extractor", "features", "rules"]] = {
        "model.cbm": "scorer",
        "extractor.json": "extractor",
        "features.json": "features",
        "rules.json": "rules",
        "public_rules.json": "rules",
        "Betterleaks-LICENSE": "rules",
        "labels.json": "scorer",
        "dependencies.lock": "scorer",
    }
    manifest = BundleManifest(
        schema_version="1.0",
        variant="B0",
        label_schema="binary-credential-v1",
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
                else "text"
                if p.name == "Betterleaks-LICENSE"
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


def build_backend(
    scorer: Scorer,
    key: SecretStr,
    *,
    bypass_enabled: bool = True,
    key_id: str = "b0-v1",
    identity: BackendIdentity | None = None,
    max_candidates_per_file: int = 10000,
    max_candidates: int = 1000000,
) -> CascadeBackend:
    return CascadeBackend(
        TextCandidateExtractor(max_candidates_per_file),
        HandcraftedFeatures(),
        scorer,
        StructuralBypass(),
        Fingerprinter(key, key_id),
        identity
        or BackendIdentity(
            name="custom",
            version="binary-3.1",
            rules_version=RULES_VERSION,
            bundle_sha256=scorer.bundle_sha256,
            training_run_id=scorer.training_run_id,
        ),
        bypass_enabled=bypass_enabled,
        max_candidates=max_candidates,
    )
