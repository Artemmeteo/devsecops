import importlib.metadata
import json
from pathlib import Path
from typing import TYPE_CHECKING, NotRequired, TypedDict

from pydantic import Field

from secret_scanner.domain.base import ValueModel
from secret_scanner.infrastructure.data.snapshot import log_inputs
from secret_scanner.infrastructure.ml.evaluation import PROTOCOL
from secret_scanner.infrastructure.ml.experiments import (
    B0Config,
    B0TrainResult,
    TrainingData,
    b0_parameters,
    credential_scores,
    fit_catboost,
    select_threshold,
    start_tracking,
    train,
    training_data,
)
from secret_scanner.infrastructure.ml.rule_artifacts import log_rule_artifacts

if TYPE_CHECKING:
    import optuna


class IntRange(TypedDict):
    low: int
    high: int
    step: NotRequired[int]


class FloatRange(TypedDict):
    low: float
    high: float
    log: bool


class SearchSpace(TypedDict):
    iterations: IntRange
    depth: IntRange
    learning_rate: FloatRange
    class_weights: list[str]


SEARCH_SPACE: SearchSpace = {
    "iterations": {"low": 100, "high": 1000, "step": 50},
    "depth": {"low": 4, "high": 10},
    "learning_rate": {"low": 0.01, "high": 0.3, "log": True},
    "class_weights": ["none", "balanced"],
}
CV_FOLDS = 5
SELECTION = (
    f"Optuna TPE; maximize out-of-fold candidate recall on {CV_FOLDS} repository-grouped "
    "folds of train; precision tie-break; threshold grid 0.05..0.95; "
    "validation only for the final threshold"
)


class B0TuningConfig(ValueModel):
    n_trials: int = Field(default=20, ge=1, le=500)
    seed: int = Field(default=20261016, ge=0, le=2**32 - 1)
    timeout: float | None = Field(default=None, gt=0)
    min_f2: float = Field(default=0.65, ge=0, le=1)


class B0TuningResult(TypedDict):
    run_id: str
    best_trial_run_id: str
    best_trial_number: int
    best_cv_recall: float
    best_params: dict[str, int | float | str]
    completed_trials: int
    test_evaluated: bool
    training: B0TrainResult


def suggest_config(trial: optuna.Trial) -> B0Config:
    return B0Config.model_validate(
        {
            "iterations": trial.suggest_int("iterations", **SEARCH_SPACE["iterations"]),
            "depth": trial.suggest_int("depth", **SEARCH_SPACE["depth"]),
            "learning_rate": trial.suggest_float("learning_rate", **SEARCH_SPACE["learning_rate"]),
            "class_weights": trial.suggest_categorical(
                "class_weights", SEARCH_SPACE["class_weights"]
            ),
        }
    )


def repository_folds(data: TrainingData, seed: int) -> list[tuple[list[int], list[int]]]:
    from sklearn.model_selection import StratifiedGroupKFold

    repository = {r.path: r.repository_id for r in data["records"]}
    groups = [repository[c.path] for c in data["train_candidates"]]
    labels = data["train_labels"]
    splitter = StratifiedGroupKFold(n_splits=CV_FOLDS, shuffle=True, random_state=seed)
    return [(list(fit), list(held)) for fit, held in splitter.split(labels, labels, groups)]


def cross_validate(
    config: B0Config,
    data: TrainingData,
    folds: list[tuple[list[int], list[int]]],
    min_f2: float,
) -> tuple[dict[str, float], float]:
    features, labels = data["train_features"], data["train_labels"]
    scores = [0.0] * len(labels)
    for fit, held in folds:
        model = fit_catboost(config, tuple(features[i] for i in fit), [labels[i] for i in fit])
        held_scores = credential_scores(model, tuple(features[i] for i in held))
        for index, score in zip(held, held_scores, strict=True):
            scores[index] = score
    return select_threshold(labels, scores, "recall", min_f2)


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

    selection = SELECTION + f"; candidate F2 >= {config.min_f2}"
    data = training_data(snapshot, digest)
    folds = repository_folds(data, config.seed)
    output.mkdir(parents=True, exist_ok=False)
    start_tracking(tracking_uri)
    with mlflow.start_run(run_name="tune-B0-optuna") as run:
        mlflow.set_tags({"run_kind": "tuning", "variant": "B0", "stage": "02"})
        datasets = log_inputs(data["records"], snapshot_uri, digest)
        log_rule_artifacts()
        mlflow.log_params(
            {
                **config.model_dump(),
                "snapshot_uri": snapshot_uri,
                "snapshot_sha256": digest,
                "selection": selection,
                "objective": "recall",
                "cv_folds": CV_FOLDS,
                "test_evaluated": False,
                "optuna_version": importlib.metadata.version("optuna"),
                "sampler": "TPESampler",
                "n_jobs": 1,
            }
        )
        mlflow.log_dict(dict(SEARCH_SPACE), "optimization/search-space.json")
        mlflow.log_dict(dict(PROTOCOL), "evaluation/protocol.json")
        mlflow.log_dict(
            {"train": data["train_stats"], "validation": data["validation_stats"]},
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
                    metrics, threshold = cross_validate(trial_config, data, folds, config.min_f2)
                except ValueError as error:
                    if str(error) != "no_feasible_threshold":
                        raise
                    mlflow.set_tag("trial_state", "pruned_no_feasible_threshold")
                    mlflow.end_run()
                    raise optuna.TrialPruned("no_feasible_threshold") from None
                mlflow.log_metrics(
                    {"cv_" + key: value for key, value in metrics.items()},
                    dataset=datasets["train"],
                )
                mlflow.log_metric("cv_threshold", threshold)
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
        mlflow.log_metric("best_cv_recall", float(best.value))
        training = train(
            snapshot,
            digest,
            snapshot_uri,
            tracking_uri,
            output,
            project,
            B0Config.model_validate(best.params),
            data=data,
            nested=True,
            objective="recall",
            min_validation_f2=config.min_f2,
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
            "best_cv_recall": float(best.value),
            "best_params": best.params,
            "completed_trials": len(completed),
            "test_evaluated": False,
            "training": training,
        }
        mlflow.log_dict(dict(result), "optimization/results.json")
        (output / "optimization.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result
