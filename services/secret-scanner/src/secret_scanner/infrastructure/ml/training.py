import json
from pathlib import Path
from typing import Literal, TypedDict

from secret_scanner.infrastructure.data.snapshot import (
    experiment_snapshot,
    log_inputs,
    read_snapshot,
    sha,
)
from secret_scanner.infrastructure.ml.bundles import load
from secret_scanner.infrastructure.ml.evaluation import PROTOCOL, candidate_metrics
from secret_scanner.infrastructure.ml.experiments import (
    fixed_candidates,
    git_state,
    start_tracking,
)
from secret_scanner.infrastructure.ml.judged_evaluation import JudgedEvaluation
from secret_scanner.infrastructure.registry.mlflow import logged_model_id


class BenchmarkResult(TypedDict):
    test_fraction: float
    test_subset_sha256: str | None
    evaluator_version: str
    variant: Literal["B0"] | None
    run_id: str
    split: str
    test_evaluated: bool
    candidate: dict[str, float]
    end_to_end: JudgedEvaluation
    candidate_stats: dict[str, int]
    threshold: float
    training_run_id: str
    manifest_sha256: str


def benchmark(
    bundle: Path,
    root: Path,
    split: str,
    tracking: str,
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
    scorer, manifest = load(bundle)
    if ref["digest"] not in manifest.provenance.dataset_fingerprints:
        raise ValueError("benchmark_snapshot_mismatch")
    git_commit, dirty = git_state(Path(__file__).resolve().parent)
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
                "git_revision": git_commit,
                "git_dirty": dirty,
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
        result: BenchmarkResult = {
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
    return result
