import importlib.metadata
import json
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from secret_scanner.domain.bundle import (
    BundleManifest,
    ClassMapping,
    Component,
    Dependency,
    EncoderIdentity,
    Feature,
    Provenance,
    Thresholds,
)
from secret_scanner.domain.models import (
    Candidate,
    CandidatePrediction,
    ClassProbability,
    ReasonCode,
    SecretType,
)
from secret_scanner.infrastructure.data.snapshot import sha
from secret_scanner.infrastructure.extraction.candidates import EXTRACTOR_VERSION, RULES_VERSION
from secret_scanner.infrastructure.extraction.features import FEATURE_ORDER, FEATURE_VERSION
from secret_scanner.infrastructure.extraction.public_rules import (
    PUBLIC_RULES_PATH,
    PUBLIC_RULES_SHA256,
)
from secret_scanner.infrastructure.ml.b0 import PREPROCESSING, B0Scorer
from secret_scanner.infrastructure.ml.context import (
    CODEBERT,
    CODET5,
    ContextPolicy,
    FrozenContextEncoder,
)
from secret_scanner.infrastructure.ml.integrity import verify_files
from secret_scanner.infrastructure.ml.stacking import MLPHead, meta_features

if TYPE_CHECKING:
    import numpy as np
    from catboost import CatBoostClassifier
    from numpy.typing import NDArray

CLASS_ORDER = (
    ClassMapping(label="0", secret_type=SecretType.non_secret),
    ClassMapping(label="1", secret_type=SecretType.credential),
)


class HybridScorer:
    def __init__(
        self,
        a: CatBoostClassifier,
        head: MLPHead,
        meta: CatBoostClassifier,
        encoder: FrozenContextEncoder,
        thresholds: Thresholds,
    ) -> None:
        self.model = a
        self.head = head
        self.meta = meta
        self.encoder = encoder
        self.thresholds = thresholds
        self.class_order = CLASS_ORDER
        self.bundle_sha256: str | None = None
        self.training_run_id: str | None = None

    def predict(
        self,
        features: tuple[tuple[float, ...], ...] | NDArray[np.float64],
        embeddings: tuple[tuple[float, ...], ...] | NDArray[np.float32],
    ) -> list[float]:
        import numpy as np

        if len(features) == 0:
            return []
        x = np.asarray(features)
        a = self.model.predict_proba(x, thread_count=2)[:, 1]
        b = self.head.predict(embeddings)
        return [
            float(v) for v in self.meta.predict_proba(meta_features(a, b, x), thread_count=2)[:, 1]
        ]

    def score(
        self,
        candidates: tuple[Candidate, ...],
        features: tuple[tuple[float, ...], ...],
        embeddings: tuple[tuple[float, ...], ...] | None = None,
    ) -> tuple[CandidatePrediction, ...]:
        if len(candidates) != len(features) or any(len(r) != len(FEATURE_ORDER) for r in features):
            raise ValueError("hybrid_feature_shape")
        vectors = embeddings if embeddings is not None else self.encoder.encode(candidates)
        if len(vectors) != len(candidates) or any(
            len(v) != self.encoder.dimension for v in vectors
        ):
            raise ValueError("hybrid_embedding_shape")
        scores = self.predict(features, vectors)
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
                    ClassProbability(secret_type=SecretType.credential, probability=p),
                ),
                reason_codes=(
                    ReasonCode.uncertain
                    if self.thresholds.non_secret_max < p < self.thresholds.secret_min
                    else ReasonCode.model_threshold,
                ),
            )
            for c, p in zip(candidates, scores, strict=True)
        )


type Scorer = B0Scorer | HybridScorer


def write_manifest(directory: Path, manifest: BundleManifest) -> BundleManifest:
    roles = {c.path: c.role for c in manifest.components}
    components = []
    for path in sorted(directory.rglob("*")):
        if not path.is_file() or path.name == "manifest.json":
            continue
        name = path.relative_to(directory).as_posix()
        role = roles.get(name, "encoder" if name.startswith("encoder/") else "scorer")
        components.append(Component(role=role, path=name, sha256=sha(path), format="native"))
    manifest = manifest.model_copy(update={"components": tuple(components)})
    (directory / "manifest.json").write_text(manifest.model_dump_json(indent=2))
    return manifest


def save_hybrid(
    directory: Path,
    variant: Literal["E0", "E1"],
    a: CatBoostClassifier,
    head: MLPHead,
    meta: CatBoostClassifier,
    encoder_dir: Path,
    policy: ContextPolicy,
    thresholds: Thresholds,
    run_id: str,
    digest: str,
    git_commit: str,
    project: Path,
) -> BundleManifest:
    import numpy as np

    directory.mkdir(parents=True, exist_ok=False)
    a.save_model(str(directory / "model.cbm"))
    meta.save_model(str(directory / "meta.cbm"))
    np.savez(directory / "head.npz", allow_pickle=False, **head.state)
    target = directory / "encoder"
    target.mkdir()
    import torch
    from safetensors.torch import save_file

    state = torch.load(encoder_dir / "pytorch_model.bin", map_location="cpu", weights_only=True)
    shards: list[dict[str, torch.Tensor]] = []
    current: dict[str, torch.Tensor] = {}
    size = 0
    total = 0
    for name, tensor in state.items():
        tensor_size = tensor.numel() * tensor.element_size()
        if current and size + tensor_size > 32 * 1024 * 1024:
            shards.append(current)
            current = {}
            size = 0
        current[name] = tensor
        size += tensor_size
        total += tensor_size
    if current:
        shards.append(current)
    index: dict[str, str] = {}
    for number, shard in enumerate(shards, 1):
        filename = f"model-{number:05d}-of-{len(shards):05d}.safetensors"
        save_file(
            {k: v.contiguous().clone() for k, v in shard.items()},
            str(target / filename),
            metadata={"format": "pt"},
        )
        index.update({k: filename for k in shard})
    (target / "model.safetensors.index.json").write_text(
        json.dumps({"metadata": {"total_size": total}, "weight_map": index})
    )
    del state, shards, current
    for path in encoder_dir.iterdir():
        if path.is_file() and path.name not in {".gitattributes", "pytorch_model.bin"}:
            shutil.copy2(path, target / path.name)
    configs = {
        "context.json": policy.model_dump(),
        "features.json": {"version": FEATURE_VERSION, "order": list(FEATURE_ORDER)},
        "extractor.json": {
            "version": EXTRACTOR_VERSION,
            "preprocessing": PREPROCESSING.model_dump(),
        },
        "rules.json": {
            "version": RULES_VERSION,
            "allowlist": ["pem-private-key-der"],
            "bypass_enabled": True,
            "public_rules_sha256": PUBLIC_RULES_SHA256,
        },
        "labels.json": {"schema": "binary-credential-v1", "non_secret": 0, "credential": 1},
    }
    for name, value in configs.items():
        (directory / name).write_text(json.dumps(value, sort_keys=True))
    (directory / "public_rules.json").write_bytes(PUBLIC_RULES_PATH.read_bytes())
    (directory / "Betterleaks-LICENSE").write_bytes(
        PUBLIC_RULES_PATH.with_name("Betterleaks-LICENSE").read_bytes()
    )
    shutil.copy2(project / "uv.lock", directory / "dependencies.lock")
    model = CODEBERT if variant == "E0" else CODET5
    manifest = BundleManifest(
        schema_version="1.0",
        variant=variant,
        label_schema="binary-credential-v1",
        pipeline_kind="hybrid",
        components=(
            Component(
                role="rules",
                path="Betterleaks-LICENSE",
                sha256=sha(directory / "Betterleaks-LICENSE"),
                format="text",
            ),
            Component(
                role="rules",
                path="public_rules.json",
                sha256=PUBLIC_RULES_SHA256,
                format="json",
            ),
            Component(
                role="extractor",
                path="extractor.json",
                sha256=sha(directory / "extractor.json"),
                format="json",
            ),
            Component(
                role="features",
                path="features.json",
                sha256=sha(directory / "features.json"),
                format="json",
            ),
            Component(
                role="scorer",
                path="model.cbm",
                sha256=sha(directory / "model.cbm"),
                format="catboost-cbm",
            ),
            Component(
                role="encoder",
                path="encoder/config.json",
                sha256=sha(directory / "encoder/config.json"),
                format="json",
            ),
            Component(
                role="tokenizer",
                path="encoder/vocab.json",
                sha256=sha(directory / "encoder/vocab.json"),
                format="json",
            ),
        ),
        feature_schema_version=FEATURE_VERSION,
        feature_order=tuple(Feature(name=n, dtype="float64") for n in FEATURE_ORDER),
        class_order=CLASS_ORDER,
        thresholds=thresholds,
        extractor_version=EXTRACTOR_VERSION,
        rules_version=RULES_VERSION,
        preprocessing=PREPROCESSING,
        encoder=EncoderIdentity(
            model_id=model[0],
            revision=model[1],
            tokenizer_id=model[0],
            tokenizer_revision=model[1],
            pooling=policy.pooling,
            embedding_dimension=768 if variant == "E0" else 256,
            license="MIT" if variant == "E0" else "BSD-3-Clause",
        ),
        dependencies=tuple(
            Dependency(name=n, version=importlib.metadata.version(n))
            for n in [
                "catboost",
                "numpy",
                "torch",
                "transformers",
                "pydantic",
                "cryptography",
                "mlflow",
            ]
        ),
        provenance=Provenance(
            created_at=datetime.now(UTC),
            git_commit=git_commit,
            training_run_id=run_id,
            dataset_fingerprints=(digest,),
            dependency_lock_sha256=sha(project / "uv.lock"),
        ),
    )
    return write_manifest(directory, manifest)


def verify(directory: Path) -> BundleManifest:
    if directory.is_symlink() or (directory / "manifest.json").is_symlink():
        raise ValueError("bundle_symlink")
    manifest = BundleManifest.model_validate_json((directory / "manifest.json").read_bytes())
    if manifest.variant is None or manifest.label_schema != "binary-credential-v1":
        raise ValueError("binary_bundle_required")
    verify_files(directory, manifest)
    if (
        manifest.class_order != CLASS_ORDER
        or manifest.pipeline_kind != ("b0" if manifest.variant == "B0" else "hybrid")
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
    labels = json.loads((directory / "labels.json").read_text())
    expected_labels = (
        {"version": "labels-3.1", "task": "binary", "unknown_positive_type": True}
        if manifest.variant == "B0"
        else {"schema": "binary-credential-v1", "non_secret": 0, "credential": 1}
    )
    if labels != expected_labels:
        raise ValueError("label_config_mismatch")
    if sha(directory / "dependencies.lock") != manifest.provenance.dependency_lock_sha256:
        raise ValueError("bundle_lock_mismatch")
    for d in manifest.dependencies:
        if importlib.metadata.version(d.name) != d.version:
            raise ValueError("bundle_dependency_mismatch")
    return manifest


def load(
    directory: Path, *, device: str = "cpu", cache: Path | None = None, snapshot: str = "inference"
) -> tuple[Scorer, BundleManifest]:
    import numpy as np
    from catboost import CatBoostClassifier

    manifest = verify(directory)
    a = CatBoostClassifier()
    a.load_model(str(directory / "model.cbm"))
    if list(a.classes_) != [0, 1] or len(a.feature_names_) != len(FEATURE_ORDER):
        raise ValueError("model_class_or_feature_order")
    if manifest.variant == "B0":
        scorer: Scorer = B0Scorer(a, manifest.thresholds, manifest.class_order)
    else:
        policy = ContextPolicy.model_validate_json((directory / "context.json").read_bytes())
        expected = CODEBERT if manifest.variant == "E0" else CODET5
        if (
            manifest.encoder is None
            or (manifest.encoder.model_id, manifest.encoder.revision) != expected
        ):
            raise ValueError("unsupported_encoder_revision")
        if (
            manifest.encoder.pooling != policy.pooling
            or manifest.encoder.tokenizer_revision != expected[1]
        ):
            raise ValueError("encoder_policy_mismatch")
        encoder = FrozenContextEncoder(
            directory / "encoder", expected, policy, device=device, cache=cache, snapshot=snapshot
        )
        with np.load(directory / "head.npz", allow_pickle=False) as state:
            head = MLPHead({k: state[k] for k in state.files})
        shapes = {
            "mean": (encoder.dimension,),
            "scale": (encoder.dimension,),
            "w1": (32, encoder.dimension),
            "b1": (32,),
            "w2": (1, 32),
            "b2": (1,),
        }
        if set(head.state) != set(shapes) or any(
            head.state[k].shape != shape or not np.isfinite(head.state[k]).all()
            for k, shape in shapes.items()
        ):
            raise ValueError("head_schema")
        if (head.state["scale"] <= 0).any():
            raise ValueError("head_scale")
        meta = CatBoostClassifier()
        meta.load_model(str(directory / "meta.cbm"))
        if list(meta.classes_) != [0, 1] or len(meta.feature_names_) != 7:
            raise ValueError("meta_schema")
        scorer = HybridScorer(a, head, meta, encoder, manifest.thresholds)
    scorer.bundle_sha256 = sha(directory / "manifest.json")
    scorer.training_run_id = manifest.provenance.training_run_id
    return scorer, manifest
