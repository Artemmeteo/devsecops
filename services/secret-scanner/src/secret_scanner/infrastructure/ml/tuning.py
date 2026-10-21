import importlib.metadata
import json
from pathlib import Path
from typing import TYPE_CHECKING, TypedDict

from pydantic import Field

from secret_scanner.domain.base import ValueModel
from secret_scanner.infrastructure.data.snapshot import log_inputs, read_snapshot
from secret_scanner.infrastructure.extraction.features import HandcraftedFeatures
from secret_scanner.infrastructure.ml.evaluation import PROTOCOL
from secret_scanner.infrastructure.ml.experiments import (
    B0Config,
    B0TrainResult,
    b0_parameters,
    fit_b0,
    fixed_candidates,
    start_tracking,
    train,
)
from secret_scanner.infrastructure.ml.rule_artifacts import log_rule_artifacts

if TYPE_CHECKING:
    import optuna

SEARCH_SPACE = {
    "iterations": {"low": 100, "high": 1000, "step": 50},
    "depth": {"low": 4, "high": 10},
    "learning_rate": {"low": 0.01, "high": 0.3, "log": True},
    "class_weights": ["none", "balanced"],
}
SELECTION = (
    "Optuna TPE; maximize validation candidate Recall; precision tie-break; "
    "validation threshold grid 0.05..0.95"
)


class B0TuningConfig(ValueModel):
    n_trials: int = Field(default=20, ge=1, le=500)
    seed: int = Field(default=20261016, ge=0, le=2**32 - 1)
    timeout: float | None = Field(default=None, gt=0)
    min_validation_f2: float = Field(default=0.65, ge=0, le=1)


class B0TuningResult(TypedDict):
    run_id: str
    best_trial_run_id: str
    best_trial_number: int
    best_validation_recall: float
    best_params: dict[str, int | float | str]
    completed_trials: int
    test_evaluated: bool
    training: B0TrainResult


def suggest_config(trial: optuna.Trial) -> B0Config:
    return B0Config.model_validate(
        {
            "iterations": trial.suggest_int("iterations", 100, 1000, step=50),
            "depth": trial.suggest_int("depth", 4, 10),
            "learning_rate": trial.suggest_float("learning_rate", 0.01, 0.3, log=True),
            "class_weights": trial.suggest_categorical("class_weights", ["none", "balanced"]),
        }
    )


def tune_b0(
    snapshot: Path,
    digest: str,
    snapshot_uri: str,
    tracking_uri: str,
    output: Path,
    project: Path,
    config: B0TuningConfig,
) -> B0TuningResult:
    import mlflow
    import optuna

    selection = SELECTION + f"; candidate F2 >= {config.min_validation_f2}"
    records, files = read_snapshot(snapshot, digest)
    train_candidates, train_labels, train_stats = fixed_candidates(records, files, "train")
    validation_candidates, validation_labels, validation_stats = fixed_candidates(
        records, files, "validation"
    )
    if set(train_labels) != {0, 1} or set(validation_labels) != {0, 1}:
        raise ValueError("insufficient_binary_support")
    features = HandcraftedFeatures()
    train_features = features.extract(train_candidates)
    validation_features = features.extract(validation_candidates)
    output.mkdir(parents=True, exist_ok=False)
    start_tracking(tracking_uri)
    with mlflow.start_run(run_name="tune-B0-optuna") as run:
        mlflow.set_tags({"run_kind": "tuning", "variant": "B0", "stage": "02"})
        datasets = log_inputs(records, snapshot_uri, digest)
        log_rule_artifacts()
        mlflow.log_params(
            {
                **config.model_dump(),
                "snapshot_uri": snapshot_uri,
                "snapshot_sha256": digest,
                "selection": selection,
                "objective": "recall",
                "test_evaluated": False,
                "optuna_version": importlib.metadata.version("optuna"),
                "sampler": "TPESampler",
                "n_jobs": 1,
            }
        )
        mlflow.log_dict(SEARCH_SPACE, "optimization/search-space.json")
        mlflow.log_dict(dict(PROTOCOL), "evaluation/protocol.json")
        mlflow.log_dict(
            {"train": train_stats, "validation": validation_stats},
            "evaluation/candidate_coverage.json",
        )
        study = optuna.create_study(
            direction="maximize",
            sampler=optuna.samplers.TPESampler(seed=config.seed),
            storage="sqlite:///" + (output / "optuna.db").resolve().as_posix(),
            study_name="B0-" + run.info.run_id,
        )
        study.enqueue_trial(B0Config().model_dump())

        def objective(trial: optuna.Trial) -> float:
            trial_config = suggest_config(trial)
            with mlflow.start_run(run_name=f"trial-B0-{trial.number:03d}", nested=True) as child:
                mlflow.set_tags({"run_kind": "trial", "variant": "B0", "stage": "02"})
                mlflow.log_params(
                    {
                        **b0_parameters(trial_config),
                        "class_weights": trial_config.class_weights,
                        "trial_number": trial.number,
                        "snapshot_sha256": digest,
                        "test_evaluated": False,
                    }
                )
                trial.set_user_attr("run_id", child.info.run_id)
                try:
                    _, metrics, threshold, _ = fit_b0(
                        trial_config,
                        train_features,
                        train_labels,
                        validation_features,
                        validation_labels,
                        objective="recall",
                        min_validation_f2=config.min_validation_f2,
                    )
                except ValueError as error:
                    if str(error) != "no_feasible_threshold":
                        raise
                    mlflow.set_tag("trial_state", "pruned_no_feasible_threshold")
                    raise optuna.TrialPruned("no_feasible_threshold") from None
                mlflow.log_metrics(
                    {"validation_" + key: value for key, value in metrics.items()},
                    dataset=datasets["validation"],
                )
                mlflow.log_metric("threshold", threshold)
                trial.set_user_attr("threshold", threshold)
                trial.set_user_attr("precision", metrics["precision"])
                return metrics["recall"]

        try:
            study.optimize(objective, n_trials=config.n_trials, timeout=config.timeout, n_jobs=1)
        finally:
            mlflow.log_dict(
                {
                    "trials": [
                        {
                            "number": trial.number,
                            "state": trial.state.name,
                            "value": trial.value,
                            "params": trial.params,
                            "user_attrs": trial.user_attrs,
                        }
                        for trial in study.trials
                    ]
                },
                "optimization/trials.json",
            )
            mlflow.log_artifact(str(output / "optuna.db"), "optimization")
        completed = study.get_trials(states=(optuna.trial.TrialState.COMPLETE,))
        if not completed:
            raise ValueError("no_feasible_trials")
        best = max(
            completed,
            key=lambda trial: (trial.value, trial.user_attrs["precision"], -trial.number),
        )
        if best.value is None:
            raise ValueError("completed_trial_required")
        mlflow.log_params({"best_" + key: value for key, value in best.params.items()})
        mlflow.log_metric("best_validation_recall", float(best.value))
        training = train(
            snapshot,
            digest,
            snapshot_uri,
            tracking_uri,
            output,
            project,
            B0Config.model_validate(best.params),
            nested=True,
            objective="recall",
            min_validation_f2=config.min_validation_f2,
            selection=selection,
        )
        mlflow.set_tags(
            {
                "best_trial_run_id": best.user_attrs["run_id"],
                "training_run_id": training["run_id"],
            }
        )
        result: B0TuningResult = {
            "run_id": run.info.run_id,
            "best_trial_run_id": str(best.user_attrs["run_id"]),
            "best_trial_number": best.number,
            "best_validation_recall": float(best.value),
            "best_params": best.params,
            "completed_trials": len(study.get_trials(states=(optuna.trial.TrialState.COMPLETE,))),
            "test_evaluated": False,
            "training": training,
        }
        mlflow.log_dict(dict(result), "optimization/results.json")
        (output / "optimization.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result
