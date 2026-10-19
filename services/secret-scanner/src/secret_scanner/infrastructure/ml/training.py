import json
import platform
import resource
import subprocess
import time
from pathlib import Path
from typing import Literal, TypedDict

from secret_scanner.domain.bundle import BundleManifest, Thresholds
from secret_scanner.infrastructure.data.snapshot import (
    experiment_snapshot,
    log_inputs,
    read_snapshot,
    sha,
)
from secret_scanner.infrastructure.ml.bundles import HybridScorer, load, save_hybrid
from secret_scanner.infrastructure.ml.context import CODEBERT, CODET5, ContextPolicy
from secret_scanner.infrastructure.ml.embeddings import fetch_embeddings
from secret_scanner.infrastructure.ml.evaluation import PROTOCOL, candidate_metrics
from secret_scanner.infrastructure.ml.experiments import (
    fixed_candidates,
    start_tracking,
)
from secret_scanner.infrastructure.ml.judged_evaluation import JudgedEvaluation
from secret_scanner.infrastructure.ml.stacking import StackConfig, fit_stack, meta_features
from secret_scanner.infrastructure.registry.mlflow import logged_model_id


class HybridTrainResult(TypedDict):
    variant: Literal["E0", "E1"]
    run_id: str
    model_uri: str
    manifest_sha256: str
    validation_candidate: dict[str, float]
    threshold: float
    training_seconds: float
    parity_max_abs_error: float
    test_evaluated: bool
    encoder: str
    encoder_revision: str
    peak_rss_mib: float


class RuntimeProfile(TypedDict):
    requested_device: str
    actual_device: str
    fallback: str
    encoder_batch_size: int


class BenchmarkResult(TypedDict):
    runtime: RuntimeProfile
    test_fraction: float
    test_subset_sha256: str | None
    evaluator_version: str
    variant: Literal["B0", "E0", "E1"] | None
    run_id: str
    split: str
    test_evaluated: bool
    candidate: dict[str, float]
    end_to_end: JudgedEvaluation
    candidate_stats: dict[str, int]
    threshold: float
    training_run_id: str
    manifest_sha256: str


def train_hybrid(
    root: Path, variant: Literal["E0", "E1"], tracking: str, project: Path
) -> HybridTrainResult:
    import numpy as np

    ref, snapshot = experiment_snapshot(root, tracking)
    records, _ = read_snapshot(snapshot, ref["digest"])
    config = StackConfig()
    out = root / variant
    out.mkdir(parents=True, exist_ok=False)
    embeddings, paths = fetch_embeddings(root, variant, tracking)
    with np.load(paths["train"], allow_pickle=False) as values:
        train = {k: values[k] for k in values.files}
    with np.load(paths["validation"], allow_pickle=False) as values:
        val = {k: values[k] for k in values.files}
    for data in (train, val):
        if str(data["digest"]) != ref["digest"]:
            raise ValueError("embedding_snapshot_mismatch")
    if set(train["groups"]) & set(val["groups"]):
        raise ValueError("validation_group_leakage")
    expected = CODEBERT if variant == "E0" else CODET5
    for data in (train, val):
        if (str(data["model"]), str(data["revision"])) != expected:
            raise ValueError("embedding_encoder_mismatch")
        if str(data["policy"]) != str(train["policy"]):
            raise ValueError("embedding_policy_mismatch")
        if not np.isfinite(data["embeddings"]).all() or not np.isfinite(data["features"]).all():
            raise ValueError("nonfinite_training_data")
        if len(set(data["ids"])) != len(data["ids"]) or set(data["labels"]) != {0, 1}:
            raise ValueError("training_identity_or_labels")
    policy = ContextPolicy.model_validate_json(str(train["policy"]))
    git = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=project, text=True).strip()  # noqa: S607
    dirty = bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=project, text=True))  # noqa: S607
    import mlflow

    start_tracking(tracking)
    started = time.perf_counter()
    with mlflow.start_run(run_name="train-" + variant) as run:
        datasets = log_inputs(records, ref["snapshot_uri"], ref["digest"])
        mlflow.set_tags(
            {
                "variant": variant,
                "task": "binary-credential-v1",
                "stage": "03",
                "run_kind": "training",
                "method": "masked-context group-oof stacking",
                "embeddings_run_id": embeddings["run_id"],
            }
        )
        mlflow.log_params(
            {
                **config.model_dump(),
                "snapshot_sha256": ref["digest"],
                "snapshot_uri": ref["snapshot_uri"],
                "embeddings_uri": embeddings["embeddings_uri"],
                "embeddings_train_sha256": embeddings["sha256"]["train"],
                "embeddings_validation_sha256": embeddings["sha256"]["validation"],
                "dataset": "CredData",
                "class_order": "non_secret=0,credential=1",
                "encoder": str(train["model"]),
                "encoder_revision": str(train["revision"]),
                "tokenizer_revision": str(train["revision"]),
                "device_requested": "auto",
                "device_actual": str(train["device"]),
                "device_fallback": "none",
                "catboost_device": "CPU",
                "git_revision": git,
                "git_dirty": dirty,
                "policy": policy.model_dump_json(),
                "split_sha256": sha(snapshot / "split.json"),
                "evaluator": PROTOCOL["version"],
                "test_evaluated": False,
            }
        )
        a, head, meta, provenance = fit_stack(
            train["features"],
            train["embeddings"],
            train["labels"],
            train["groups"],
            train["ids"],
            config,
        )
        scores = [
            float(p)
            for p in meta.predict_proba(
                meta_features(
                    a.predict_proba(val["features"], thread_count=2)[:, 1],
                    head.predict(val["embeddings"]),
                    val["features"],
                ),
                thread_count=2,
            )[:, 1]
        ]
        trials = [
            (candidate_metrics(val["labels"].tolist(), scores, t), t)
            for t in PROTOCOL["threshold_grid"]
        ]
        metrics, threshold = max(
            trials, key=lambda pair: (pair[0]["f2"], pair[0]["precision"], pair[1])
        )
        bundle = out / "bundle"
        save_hybrid(
            bundle,
            variant,
            a,
            head,
            meta,
            root / "encoders" / str(train["model"]).split("/")[-1],
            policy,
            Thresholds(secret_min=threshold, non_secret_max=threshold / 2),
            run.info.run_id,
            ref["digest"],
            git,
            project,
        )
        restored, manifest = load(bundle)
        if not isinstance(restored, HybridScorer):
            raise TypeError("hybrid_bundle_required")
        parity = max(
            abs(x - y)
            for x, y in zip(
                scores, restored.predict(val["features"], val["embeddings"]), strict=True
            )
        )
        if parity > 1e-10:
            raise ValueError("serialization_parity_failed")
        restored.encoder.close()
        from secret_scanner.infrastructure.ml.pyfunc import log_pyfunc

        model_info = log_pyfunc(bundle, project)
        result: HybridTrainResult = {
            "variant": variant,
            "run_id": run.info.run_id,
            "model_uri": model_info.model_uri,
            "manifest_sha256": sha(bundle / "manifest.json"),
            "validation_candidate": metrics,
            "threshold": threshold,
            "training_seconds": time.perf_counter() - started,
            "parity_max_abs_error": parity,
            "test_evaluated": False,
            "encoder": str(train["model"]),
            "encoder_revision": str(train["revision"]),
            "peak_rss_mib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            / (1048576 if platform.system() == "Darwin" else 1024),
        }
        mlflow.log_dict(dict(provenance), "training/oof-provenance.json")
        mlflow.log_dict(
            {
                "context": policy.model_dump(),
                "stack": config.model_dump(),
                "labels": ["non_secret", "credential"],
                "features": [f.model_dump() for f in manifest.feature_order],
            },
            "training/config.json",
        )
        mlflow.log_dict(
            {d.name: d.version for d in manifest.dependencies}, "environment/dependencies.json"
        )
        mlflow.log_metrics(
            {"validation_" + k: v for k, v in metrics.items()}, dataset=datasets["validation"]
        )
        mlflow.log_metrics(
            {
                "training_seconds": result["training_seconds"],
                "parity_max_abs_error": parity,
                "peak_rss_mib": result["peak_rss_mib"],
            }
        )
        mlflow.log_dict(
            {
                "python": platform.python_version(),
                "platform": platform.platform(),
                "machine": platform.machine(),
                "encoder_frozen": True,
                "catboost_threads": 2,
                "embedding_training_batch_size": 8,
                "inference_batch_size": 32,
            },
            "environment/runtime.json",
        )
        mlflow.log_dict(dict(PROTOCOL), "evaluation/protocol.json")
        mlflow.log_dict(dict(result), "evaluation/results.json")
        (out / "results.json").write_text(json.dumps(result, indent=2))
    return result


def load_manifest(bundle: Path) -> BundleManifest:
    return BundleManifest.model_validate_json((bundle / "manifest.json").read_bytes())


def benchmark(
    bundle: Path,
    root: Path,
    split: str,
    tracking: str,
    device: str = "cpu",
    *,
    bypass_enabled: bool = True,
    test_fraction: float = 1.0,
) -> BenchmarkResult:
    if not 0 < test_fraction <= 1 or (split != "test" and test_fraction != 1):
        raise ValueError("invalid_test_fraction")
    if split == "test":
        from secret_scanner.infrastructure.ml.comparison import check_test_freeze

        check_test_freeze(root, bundle)
    ref, snapshot = experiment_snapshot(root, tracking)
    records, files = read_snapshot(snapshot, ref["digest"])
    scorer, manifest = load(
        bundle,
        device=device,
        cache=root / (str(load_manifest(bundle).variant) + "-embeddings.sqlite"),
        snapshot=ref["digest"],
    )
    if ref["digest"] not in manifest.provenance.dataset_fingerprints:
        raise ValueError("benchmark_snapshot_mismatch")
    import mlflow

    start_tracking(tracking)
    with mlflow.start_run(run_name="evaluate-" + str(manifest.variant) + "-" + split) as run:
        datasets = log_inputs(records, ref["snapshot_uri"], ref["digest"])
        mlflow.set_tags({"variant": manifest.variant, "run_kind": "evaluation", "stage": "03"})
        model_id = logged_model_id(
            tracking, manifest.provenance.training_run_id, sha(bundle / "manifest.json")
        )
        mlflow.log_params(
            {
                "snapshot_sha256": ref["digest"],
                "split": split,
                "test_evaluated": split == "test",
                "training_run_id": manifest.provenance.training_run_id,
                "bundle_sha256": sha(bundle / "manifest.json"),
                "threshold": manifest.thresholds.secret_min,
                "evaluator": PROTOCOL["version"],
                "bypass_enabled": bypass_enabled,
                "device": device,
            }
        )
        from secret_scanner.infrastructure.ml.scope import ensure_scope

        scope = ensure_scope(root / "profile-scope.json", records, files, ref["digest"])
        mlflow.log_param("profile_scope_sha256", sha(root / "profile-scope.json"))
        mlflow.log_dict(scope.model_dump(mode="json"), "evaluation/profile-scope.json")
        quality_records = records
        profile_paths = list(getattr(scope, split))
        subset_sha256 = None
        if split == "test" and test_fraction < 1:
            from secret_scanner.infrastructure.ml.scope import ensure_test_subset

            subset_path = root / "test-subset.json"
            subset = ensure_test_subset(
                subset_path,
                records,
                files,
                ref["digest"],
                sha(root / "frozen-configs.json"),
                test_fraction,
            )
            chosen = set(subset.paths)
            quality_records = [r for r in records if r.split == split and r.path in chosen]
            profile_paths = list(subset.profile_paths)
            subset_sha256 = sha(subset_path)
            mlflow.log_dict(subset.model_dump(mode="json"), "evaluation/test-subset.json")
            mlflow.log_param("test_subset_sha256", subset_sha256)
        mlflow.log_param("test_fraction", test_fraction)
        candidates, labels, stats = fixed_candidates(quality_records, files, split)
        from secret_scanner.infrastructure.extraction.features import HandcraftedFeatures

        scores: list[float] = []
        chunk_size = 1024
        mlflow.log_param("candidate_scoring_chunk_size", chunk_size)
        for offset in range(0, len(candidates), chunk_size):
            chunk = candidates[offset : offset + chunk_size]
            scores.extend(
                p.p_secret for p in scorer.score(chunk, HandcraftedFeatures().extract(chunk))
            )
        metrics = candidate_metrics(labels, scores, manifest.thresholds.secret_min)
        from secret_scanner.infrastructure.ml.judged_evaluation import evaluate_judged

        e2e = evaluate_judged(
            quality_records,
            files,
            split,
            scorer,
            selected_paths=profile_paths,
            bypass_enabled=bypass_enabled,
        )
        runtime: RuntimeProfile = {
            "requested_device": device,
            "actual_device": scorer.encoder.device if isinstance(scorer, HybridScorer) else "cpu",
            "fallback": scorer.encoder.fallback if isinstance(scorer, HybridScorer) else "none",
            "encoder_batch_size": scorer.encoder.batch_size
            if isinstance(scorer, HybridScorer)
            else 0,
        }
        mlflow.log_params({"runtime_" + k: v for k, v in runtime.items()})
        result: BenchmarkResult = {
            "runtime": runtime,
            "test_fraction": test_fraction,
            "test_subset_sha256": subset_sha256,
            "evaluator_version": PROTOCOL["version"],
            "variant": manifest.variant,
            "run_id": run.info.run_id,
            "split": split,
            "test_evaluated": split == "test",
            "candidate": metrics,
            "end_to_end": e2e,
            "candidate_stats": stats,
            "threshold": manifest.thresholds.secret_min,
            "training_run_id": manifest.provenance.training_run_id,
            "manifest_sha256": sha(bundle / "manifest.json"),
        }
        mlflow.log_metrics(
            {"candidate_" + k: v for k, v in metrics.items()},
            model_id=model_id,
            dataset=datasets[split],
        )
        mlflow.log_metrics(
            {"e2e_" + k: v for k, v in e2e["metrics"].items()},
            model_id=model_id,
            dataset=datasets[split],
        )
        mlflow.log_dict(dict(PROTOCOL), "evaluation/protocol.json")
        mlflow.log_dict(dict(result), "evaluation/results.json")
        mlflow.log_dict(
            {
                "errors": [
                    {"id": c.candidate_id, "label": y, "p_credential": p}
                    for c, y, p in zip(candidates, labels, scores, strict=True)
                    if (p >= manifest.thresholds.secret_min) != bool(y)
                ][:100]
            },
            "evaluation/redacted-errors.json",
        )
        output = (
            root
            / str(manifest.variant)
            / (split + ("" if bypass_enabled else "-no-bypass") + ".json")
        )
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result, indent=2))
    if isinstance(scorer, HybridScorer):
        scorer.encoder.close()
    return result
