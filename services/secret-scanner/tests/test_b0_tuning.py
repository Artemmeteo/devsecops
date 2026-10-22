import json
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from secret_scanner.bootstrap.cli import parser
from secret_scanner.infrastructure.ml.tuning import B0TuningConfig


@pytest.mark.parametrize(
    "changes", [{"n_trials": 0}, {"timeout": 0}, {"seed": -1}, {"min_validation_f2": 1.1}]
)
def test_tuning_rejects_invalid_budget(changes):
    with pytest.raises(ValidationError):
        B0TuningConfig(**changes)


def test_tuning_cli_accepts_explicit_budget_and_seed():
    args = parser().parse_args(
        [
            "tune-b0",
            "--snapshot-uri",
            "runs:/fixture/snapshot",
            "--digest",
            "a" * 64,
            "--output",
            "output",
            "--n-trials",
            "3",
            "--seed",
            "42",
            "--timeout",
            "60",
        ]
    )
    assert args.command == "tune-b0"
    assert (args.n_trials, args.seed, args.timeout) == (3, 42, 60)


def test_seeded_optuna_search_is_reproducible():
    optuna = pytest.importorskip("optuna")
    from secret_scanner.infrastructure.ml.experiments import B0Config
    from secret_scanner.infrastructure.ml.tuning import suggest_config

    histories = []
    for _ in range(2):
        study = optuna.create_study(sampler=optuna.samplers.TPESampler(seed=42))
        study.enqueue_trial(B0Config().model_dump())
        study.optimize(lambda trial: float(suggest_config(trial).depth), n_trials=3)
        histories.append([trial.params for trial in study.trials])
    assert histories[0] == histories[1]
    assert histories[0][0] == B0Config().model_dump()


@pytest.mark.skipif(sys.platform == "win32", reason="training measures memory with resource")
def test_real_optuna_mlflow_catboost_workflow_keeps_test_out_of_selection(tmp_path, monkeypatch):
    mlflow = pytest.importorskip("mlflow")
    optuna = pytest.importorskip("optuna")
    pytest.importorskip("catboost")
    from test_extraction_training import sample

    from secret_scanner.infrastructure.data.snapshot import write_snapshot
    from secret_scanner.infrastructure.ml import experiments, tuning
    from secret_scanner.infrastructure.ml.bundles import load
    from secret_scanner.infrastructure.ml.experiments import EXPERIMENT

    previous_uri = mlflow.get_tracking_uri()
    tracking = "sqlite:///" + (tmp_path / "mlflow.db").as_posix()

    def tracking_for_test(_):
        mlflow.set_tracking_uri(tracking)
        if mlflow.get_experiment_by_name(EXPERIMENT) is None:
            mlflow.create_experiment(EXPERIMENT, artifact_location=str(tmp_path / "artifacts"))
        mlflow.set_experiment(EXPERIMENT)

    monkeypatch.setattr(experiments, "start_tracking", tracking_for_test)
    monkeypatch.setattr(tuning, "start_tracking", tracking_for_test)
    original_candidates = experiments.fixed_candidates
    evaluated_splits = []

    def candidates_without_test(records, files, split):
        assert split != "test"
        evaluated_splits.append(split)
        return original_candidates(records, files, split)

    monkeypatch.setattr(experiments, "fixed_candidates", candidates_without_test)
    records = []
    files = {}
    for split in ("train", "validation", "test"):
        for index in range(10):
            positive = index % 2 == 0
            value = f"SyntheticUnique{split}{index}P4ss42" if positive else f"example-{index}"
            row = sample(repo=f"{split}{index}", value=value, label=positive, split=split)
            records.append(row)
            files[row.path] = f'password="{value}"'
    snapshot, digest = write_snapshot(tmp_path / "snapshots", records, files, {}, {"lineage": []})
    try:
        tracking_for_test(tracking)
        with mlflow.start_run(run_name="fixture-snapshot") as dataset:
            mlflow.set_tag("dataset_version", "v1")
            snapshot_uri = f"runs:/{dataset.info.run_id}/snapshot-{digest}"
        output = tmp_path / "optimized"
        result = tuning.tune_b0(
            snapshot,
            digest,
            snapshot_uri,
            tracking,
            output,
            Path(__file__).parents[1],
            B0TuningConfig(n_trials=2, seed=42),
        )
        assert result["completed_trials"] == 2 and result["test_evaluated"] is False
        assert result["training"]["pyfunc_parity"] is True
        assert set(evaluated_splits) == {"train", "validation"}
        client = mlflow.MlflowClient()
        parent = client.get_run(result["run_id"])
        assert parent.info.status == "FINISHED" and parent.data.tags["run_kind"] == "tuning"
        children = client.search_runs(
            [parent.info.experiment_id],
            filter_string=f"tags.mlflow.parentRunId = '{result['run_id']}'",
        )
        assert len(children) == 3
        assert sorted(child.data.tags["run_kind"] for child in children) == [
            "training",
            "trial",
            "trial",
        ]
        assert all(child.info.status == "FINISHED" for child in children)
        best_trial = client.get_run(result["best_trial_run_id"])
        assert best_trial.data.metrics["cv_recall"] == result["best_cv_recall"]
        _, manifest = load(output / "bundle")
        assert manifest.provenance.training_run_id == result["training"]["run_id"]
        assert len(manifest.feature_order) == 30
        assert (output / "bundle/public_rules.json").is_file()
        persisted = optuna.load_study(
            study_name="B0-" + result["run_id"],
            storage="sqlite:///" + (output / "optuna.db").as_posix(),
        )
        assert persisted.best_value == result["best_cv_recall"]
        assert persisted.trials[result["best_trial_number"]].params == result["best_params"]
        assert json.loads((output / "optimization.json").read_text()) == result
        artifacts = {item.path for item in client.list_artifacts(result["run_id"], "rules")}
        assert {
            "rules/catalog.json",
            "rules/public_rules.json",
            "rules/Betterleaks-LICENSE",
        } <= artifacts
        with pytest.raises(FileExistsError):
            tuning.tune_b0(
                snapshot,
                digest,
                snapshot_uri,
                tracking,
                output,
                Path(__file__).parents[1],
                B0TuningConfig(n_trials=1),
            )
    finally:
        mlflow.end_run()
        mlflow.set_tracking_uri(previous_uri)


def test_recall_threshold_respects_f2_floor(monkeypatch):
    catboost = pytest.importorskip("catboost")
    from secret_scanner.infrastructure.ml.experiments import B0Config, fit_b0

    scores = [0.9] * 4 + [0.1] + [0.5] * 9
    labels = [1] * 5 + [0] * 9

    class Model:
        def __init__(self, **kwargs):
            pass

        def fit(self, features, labels):
            pass

        def predict_proba(self, features, **kwargs):
            return [[1 - score, score] for score in scores]

    monkeypatch.setattr(catboost, "CatBoostClassifier", Model)
    rows = tuple((float(index),) for index in range(len(scores)))
    _, unrestricted, unrestricted_threshold, _ = fit_b0(
        B0Config(), rows, labels, rows, labels, objective="recall"
    )
    _, guarded, threshold, _ = fit_b0(
        B0Config(), rows, labels, rows, labels, objective="recall", min_validation_f2=0.8
    )
    assert unrestricted["recall"] == 1 and unrestricted["f2"] < 0.8
    assert guarded["recall"] == 0.8 and guarded["f2"] >= 0.8
    assert threshold == 0.9 and unrestricted_threshold == 0.1
    with pytest.raises(ValueError, match="no_feasible_threshold"):
        fit_b0(B0Config(), rows, labels, rows, labels, objective="recall", min_validation_f2=1)
