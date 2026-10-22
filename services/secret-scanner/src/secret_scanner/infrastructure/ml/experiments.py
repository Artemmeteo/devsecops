import hashlib
import importlib.metadata
import json
import os
import secrets
import subprocess
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import TYPE_CHECKING, Literal, NotRequired, TypedDict

from pydantic import Field, SecretStr

from secret_scanner.domain.base import ValueModel
from secret_scanner.domain.bundle import Thresholds
from secret_scanner.domain.dataset import CanonicalSample
from secret_scanner.domain.models import Candidate, Finding, ScanRequest, SourceFile
from secret_scanner.infrastructure.data.snapshot import dataset_version, log_inputs, read_snapshot
from secret_scanner.infrastructure.extraction.candidates import (
    EXTRACTOR_VERSION,
    RULES_VERSION,
    TextCandidateExtractor,
    file_type,
)
from secret_scanner.infrastructure.extraction.features import (
    FEATURE_VERSION,
    HandcraftedFeatures,
    entropy,
)
from secret_scanner.infrastructure.ml.b0 import B0Scorer, build_backend, save_bundle
from secret_scanner.infrastructure.ml.bundles import CLASS_ORDER, load
from secret_scanner.infrastructure.ml.evaluation import (
    FULL_SCAN_PROTOCOL,
    PROTOCOL,
    candidate_metrics,
    end_to_end,
    match_label,
)

if TYPE_CHECKING:
    from catboost import CatBoostClassifier

EXPERIMENT = "AgenticSec / Secret Detection"


class B0Config(ValueModel):
    iterations: int = Field(default=250, ge=10, le=5000)
    depth: int = Field(default=6, ge=2, le=10)
    learning_rate: float = Field(default=0.06, gt=0, le=1)
    class_weights: Literal["none", "balanced"] = "none"

    def run_name(self) -> str:
        if self == B0Config():
            return "train-B0"
        suffix = "-balanced" if self.class_weights == "balanced" else ""
        return f"train-B0-d{self.depth}-i{self.iterations}-lr{self.learning_rate}{suffix}"


def b0_parameters(config: B0Config) -> dict[str, int | float | str | bool]:
    return {
        "iterations": config.iterations,
        "depth": config.depth,
        "learning_rate": config.learning_rate,
        **({"auto_class_weights": "Balanced"} if config.class_weights == "balanced" else {}),
        "loss_function": "Logloss",
        "random_seed": 20261016,
        "task_type": "CPU",
        "thread_count": 2,
        "allow_writing_files": False,
        "verbose": False,
    }


def fit_catboost(
    config: B0Config, features: tuple[tuple[float, ...], ...], labels: list[int]
) -> CatBoostClassifier:
    from catboost import CatBoostClassifier

    model = CatBoostClassifier(**b0_parameters(config))
    model.fit(list(features), labels)
    return model


def credential_scores(
    model: CatBoostClassifier, features: tuple[tuple[float, ...], ...]
) -> list[float]:
    scorer = B0Scorer(model, Thresholds(non_secret_max=0.25, secret_min=0.5), CLASS_ORDER)
    return scorer.probabilities(features)


def select_threshold(
    labels: list[int],
    scores: list[float],
    objective: Literal["f2", "recall"],
    min_f2: float,
) -> tuple[dict[str, float], float]:
    options = [
        (candidate_metrics(labels, scores, threshold), threshold)
        for threshold in PROTOCOL["threshold_grid"]
    ]
    feasible = [option for option in options if option[0]["f2"] >= min_f2]
    if not feasible:
        raise ValueError("no_feasible_threshold")
    return max(
        feasible, key=lambda option: (option[0][objective], option[0]["precision"], option[1])
    )


def fit_b0(
    config: B0Config,
    train_features: tuple[tuple[float, ...], ...],
    train_labels: list[int],
    validation_features: tuple[tuple[float, ...], ...],
    validation_labels: list[int],
    *,
    objective: Literal["f2", "recall"] = "f2",
    min_validation_f2: float = 0.0,
) -> tuple[CatBoostClassifier, dict[str, float], float, list[float]]:
    model = fit_catboost(config, train_features, train_labels)
    scores = credential_scores(model, validation_features)
    metrics, threshold = select_threshold(validation_labels, scores, objective, min_validation_f2)
    return model, metrics, threshold, scores


class TrainingData(TypedDict):
    records: list[CanonicalSample]
    files: dict[str, str]
    train_candidates: tuple[Candidate, ...]
    train_labels: list[int]
    train_stats: dict[str, int]
    train_features: tuple[tuple[float, ...], ...]
    validation_labels: list[int]
    validation_stats: dict[str, int]
    validation_features: tuple[tuple[float, ...], ...]


class ClassSupport(TypedDict):
    samples: int
    repositories: int


class CharacterStatistics(TypedDict):
    mean_length: float
    median_length: int
    digit_only: int
    contains_whitespace: int
    mean_entropy: float


class EdaSummary(TypedDict):
    files: int
    annotations: int
    repositories: int
    original_labels: dict[str, int]
    normalized_binary: dict[str, int]
    context_status: dict[str, int]
    splits: dict[str, int]
    multiline: int
    class_suggestions: dict[str, ClassSupport]
    audit_reasons: dict[str, int]
    duplicate_file_contents: int
    duplicate_annotation_values: int
    scope: str
    character_statistics: NotRequired[CharacterStatistics]


class EdaResult(TypedDict):
    run_id: str
    summary: EdaSummary


class FileEvaluation(TypedDict):
    metrics: dict[str, float]
    coverage: dict[str, int]
    slices: dict[str, dict[str, float]]
    bypass_enabled: bool


class B0TrainResult(TypedDict):
    run_id: str
    model_uri: str
    snapshot_uri: str
    snapshot_sha256: str
    threshold: float
    fixed_validation: dict[str, float]
    end_to_end_validation: FileEvaluation
    train: dict[str, int]
    validation: dict[str, int]
    roundtrip_max_abs_error: float
    test_evaluated: bool
    runtime_seconds: float
    pyfunc_parity: NotRequired[bool]


def git_state(directory: Path) -> tuple[str, bool]:
    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"],  # noqa: S607
        cwd=directory,
        text=True,
    ).strip()
    status = subprocess.check_output(["git", "status", "--porcelain"], cwd=directory, text=True)  # noqa: S607
    return commit, bool(status)


def start_tracking(uri: str) -> None:
    import mlflow

    from secret_scanner.infrastructure.registry.mlflow import validate_tracking_uri

    mlflow.set_tracking_uri(validate_tracking_uri(uri))
    mlflow.set_experiment(EXPERIMENT)
    mlflow.set_experiment_tag("mlflow.experimentKind", "custom_model_development")


def eda(
    snapshot: Path, digest: str, snapshot_uri: str, tracking_uri: str, output: Path
) -> EdaResult:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    records, files = read_snapshot(snapshot, digest)
    train = [r for r in records if r.split == "train"]
    output.mkdir(parents=True, exist_ok=True)
    table = []
    grouped: dict[tuple[str, str, str, str], list[CanonicalSample]] = defaultdict(list)
    for r in train:
        grouped[r.source, r.split, r.normalized_category, file_type(r.path)].append(r)
    for (source, split, category, language), rows in sorted(grouped.items()):
        table.append(
            {
                "source": source,
                "split": split,
                "category_suggestion": category,
                "language": language,
                "samples": len(rows),
                "repositories": len({r.repository_id for r in rows}),
                "binary_positive": sum(r.binary_label is True for r in rows),
            }
        )
    support: dict[str, ClassSupport] = {
        category: {
            "samples": sum(
                r.normalized_category == category and r.binary_label is True for r in train
            ),
            "repositories": len(
                {
                    r.repository_id
                    for r in train
                    if r.normalized_category == category and r.binary_label is True
                }
            ),
        }
        for category in ("password", "api_token", "private_key", "unknown")
    }
    summary: EdaSummary = {
        "files": len(files),
        "annotations": len(records),
        "repositories": len({r.repository_id for r in records if r.path in files}),
        "original_labels": dict(Counter(r.original_label for r in train)),
        "normalized_binary": dict(Counter(str(r.binary_label) for r in train)),
        "context_status": dict(Counter(r.context_status for r in train)),
        "splits": dict(Counter(r.split for r in records)),
        "multiline": sum(r.span is not None and r.span.end.line > r.span.start.line for r in train),
        "class_suggestions": support,
        "audit_reasons": dict(Counter(reason for r in train for reason in r.audit_reasons)),
        "duplicate_file_contents": len(files)
        - len({hashlib.sha256(text.encode()).hexdigest() for text in files.values()}),
        "duplicate_annotation_values": sum(r.context_status == "available" for r in records)
        - len({r.raw_value.get_secret_value() for r in records if r.context_status == "available"}),
        "scope": (
            "CredData obtained subset; source rule categories are not confirmed "
            "multiclass labels; X/conflicting public identifiers excluded; positives "
            "obfuscated by upstream, may contain residuals; no validity checks; "
            "incomplete annotations; label, value and character statistics use only the "
            "train split, structure and duplicate counts use all splits"
        ),
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2))
    (output / "distribution.json").write_text(json.dumps(table, indent=2))
    values = [r.raw_value.get_secret_value() for r in train if r.context_status == "available"]
    figure, axes = plt.subplots(2, 2, figsize=(11, 7))
    axes[0, 0].hist([min(len(v), 512) for v in values], bins=40)
    axes[0, 0].set_title("Value length (capped at 512)")
    axes[0, 1].hist([entropy(v) for v in values], bins=40)
    axes[0, 1].set_title("Shannon entropy")
    axes[1, 0].bar(list(summary["splits"]), list(summary["splits"].values()))
    axes[1, 0].set_title("Annotations by split")
    axes[1, 1].bar(list(summary["original_labels"]), list(summary["original_labels"].values()))
    axes[1, 1].set_title("Original labels (train)")
    figure.tight_layout()
    figure.savefig(output / "eda.png")
    plt.close(figure)
    lengths = sorted(len(v) for v in values)
    summary["character_statistics"] = {
        "mean_length": sum(lengths) / len(lengths),
        "median_length": lengths[len(lengths) // 2],
        "digit_only": sum(v.isdecimal() for v in values),
        "contains_whitespace": sum(any(c.isspace() for c in v) for v in values),
        "mean_entropy": sum(entropy(v) for v in values) / len(values),
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2))
    import mlflow

    start_tracking(tracking_uri)
    with mlflow.start_run(run_name="data-eda-" + dataset_version(snapshot_uri)) as run:
        mlflow.set_tags({"run_kind": "eda", "stage": "02"})
        log_inputs(records, snapshot_uri, digest)
        mlflow.log_params(
            {
                "stage": "02",
                "snapshot_sha256": digest,
                "snapshot_uri": snapshot_uri,
                "labels_version": "labels-3.1",
            }
        )
        mlflow.log_metrics(
            {
                key: float(summary[key])
                for key in (
                    "files",
                    "annotations",
                    "repositories",
                    "multiline",
                    "duplicate_file_contents",
                )
            }
        )
        mlflow.log_artifacts(str(output), "eda")
        result: EdaResult = {"run_id": run.info.run_id, "summary": summary}
    return result


def fixed_candidates(
    records: list[CanonicalSample], files: dict[str, str], split: str
) -> tuple[tuple[Candidate, ...], list[int], dict[str, int]]:
    annotations: dict[str, list[CanonicalSample]] = defaultdict(list)
    for row in records:
        if row.split == split:
            annotations[row.path].append(row)
    extractor = TextCandidateExtractor()
    result = []
    labels = []
    stats: Counter[str] = Counter()
    for path, rows in sorted(annotations.items()):
        if path not in files:
            stats["missing_file"] += 1
            continue
        try:
            source = SourceFile(path=path, content=SecretStr(files[path]))
            candidates = extractor.extract(source)
        except ValueError, OverflowError:
            stats["excluded_file_limits_or_encoding"] += 1
            continue
        stats["scanned_files"] += 1
        for candidate in candidates:
            label = match_label(candidate, rows)
            if label is not None:
                result.append(candidate)
                labels.append(int(label))
            else:
                stats["unjudged_candidates"] += 1
        stats["extracted_candidates"] += len(candidates)
    stats["judged_candidates"] = len(result)
    stats["positive_candidates"] = sum(labels)
    return tuple(result), labels, dict(stats)


def training_data(snapshot: Path, digest: str) -> TrainingData:
    records, files = read_snapshot(snapshot, digest)
    train_candidates, train_labels, train_stats = fixed_candidates(records, files, "train")
    validation_candidates, validation_labels, validation_stats = fixed_candidates(
        records, files, "validation"
    )
    if set(train_labels) != {0, 1} or set(validation_labels) != {0, 1}:
        raise ValueError("insufficient_binary_support")
    features = HandcraftedFeatures()
    return {
        "records": records,
        "files": files,
        "train_candidates": train_candidates,
        "train_labels": train_labels,
        "train_stats": train_stats,
        "train_features": features.extract(train_candidates),
        "validation_labels": validation_labels,
        "validation_stats": validation_stats,
        "validation_features": features.extract(validation_candidates),
    }


def evaluate_files(
    records: list[CanonicalSample],
    files: dict[str, str],
    split: str,
    scorer: B0Scorer,
    *,
    bypass_enabled: bool = True,
) -> FileEvaluation:
    key = SecretStr(secrets.token_hex(32))
    backend = build_backend(scorer, key, bypass_enabled=bypass_enabled)
    annotations = [r for r in records if r.split == split]
    paths = sorted({r.path for r in annotations})
    findings: list[Finding] = []
    candidates: list[Candidate] = []
    coverage: Counter[str] = Counter()
    byte_count = 0
    scan_seconds = 0.0
    for index, path in enumerate(paths):
        text = files.get(path)
        if text is None:
            coverage["missing"] += 1
            continue
        byte_count += len(text.encode())
        try:
            source = SourceFile(path=path, content=SecretStr(text))
        except ValueError:
            coverage["resource_limit"] += 1
            continue
        result = backend.scan(ScanRequest(request_id=f"eval-{index}", files=(source,)))
        scan_seconds += result.duration_ms / 1000
        findings.extend(result.findings)
        coverage[result.coverage.files[0].status] += 1
        if result.coverage.files[0].status == "scanned":
            candidates.extend(
                c.model_copy(
                    update={
                        "raw_value": SecretStr("x"),
                        "context": SecretStr(""),
                        "variable_name": SecretStr(""),
                    }
                )
                for c in backend.extractor.extract(source)
            )
    metrics = end_to_end(findings, candidates, annotations, len(paths), byte_count)
    metrics["runtime_seconds"] = scan_seconds
    import resource

    metrics["peak_rss_mib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (
        1048576 if os.uname().sysname == "Darwin" else 1024
    )
    metrics["files_per_second"] = coverage["scanned"] / metrics["runtime_seconds"]
    metrics["candidates_per_second"] = len(candidates) / metrics["runtime_seconds"]
    metrics["average_file_latency_ms"] = (
        1000 * metrics["runtime_seconds"] / max(1, coverage["scanned"])
    )
    metrics["needs_review_rate"] = (
        sum(f.decision == "needs_review" for f in findings) / len(candidates) if candidates else 0.0
    )
    slices: dict[str, dict[str, float]] = {}
    for kind in sorted({file_type(path) for path in paths}):
        subset = {p for p in paths if file_type(p) == kind}
        slices[kind] = end_to_end(
            [f for f in findings if f.path in subset],
            [c for c in candidates if c.path in subset],
            [r for r in annotations if r.path in subset],
            len(subset),
            sum(len(files.get(p, "").encode()) for p in subset),
        )
    return {
        "metrics": metrics,
        "coverage": dict(coverage),
        "slices": slices,
        "bypass_enabled": bypass_enabled,
    }


def train(
    snapshot: Path,
    digest: str,
    snapshot_uri: str,
    tracking_uri: str,
    output: Path,
    project: Path,
    config: B0Config,
    *,
    data: TrainingData | None = None,
    nested: bool = False,
    objective: Literal["f2", "recall"] = "f2",
    min_validation_f2: float = 0.0,
    selection: str = "validation F2; threshold grid 0.05..0.95 step 0.05; fixed hyperparameters",
) -> B0TrainResult:
    started = time.perf_counter()
    data = training_data(snapshot, digest) if data is None else data
    records, files = data["records"], data["files"]
    train_x, train_y, train_stats = (
        data["train_features"],
        data["train_labels"],
        data["train_stats"],
    )
    val_x, val_y = data["validation_features"], data["validation_labels"]
    val_stats = data["validation_stats"]
    import mlflow

    start_tracking(tracking_uri)
    output.mkdir(parents=True, exist_ok=True)
    git_commit, dirty = git_state(project)
    params = b0_parameters(config)
    with mlflow.start_run(run_name=config.run_name(), nested=nested) as run:
        mlflow.set_tags({"run_kind": "training", "variant": "B0", "stage": "02"})
        from secret_scanner.infrastructure.ml.rule_artifacts import log_rule_artifacts

        log_rule_artifacts()
        datasets = log_inputs(records, snapshot_uri, digest)
        mlflow.log_params(
            {
                **params,
                "snapshot_sha256": digest,
                "snapshot_uri": snapshot_uri,
                "git_revision": git_commit,
                "git_dirty": dirty,
                "extractor_version": EXTRACTOR_VERSION,
                "rules_version": RULES_VERSION,
                "features_version": FEATURE_VERSION,
                "labels_version": "labels-3.1",
                "test_evaluated": False,
                "class_order": "non_secret=0,credential=1",
                "selection": selection,
                "objective": objective,
                "min_validation_f2": min_validation_f2,
            }
        )
        model, metrics, threshold, scores = fit_b0(
            config,
            train_x,
            train_y,
            val_x,
            val_y,
            objective=objective,
            min_validation_f2=min_validation_f2,
        )
        scorer = B0Scorer(
            model, Thresholds(non_secret_max=threshold / 2, secret_min=threshold), CLASS_ORDER
        )
        bundle = output / "bundle"
        save_bundle(bundle, scorer, run.info.run_id, digest, git_commit, project / "uv.lock")
        restored, _ = load(bundle)
        parity = max(abs(a - b) for a, b in zip(scores, restored.probabilities(val_x), strict=True))
        if parity > 1e-12:
            raise ValueError("bundle_parity_failed")
        e2e = evaluate_files(records, files, "validation", restored)
        from secret_scanner.infrastructure.ml.pyfunc import log_pyfunc

        model_info = log_pyfunc(bundle, project)
        result: B0TrainResult = {
            "run_id": run.info.run_id,
            "model_uri": model_info.model_uri,
            "snapshot_uri": snapshot_uri,
            "snapshot_sha256": digest,
            "threshold": threshold,
            "fixed_validation": metrics,
            "end_to_end_validation": e2e,
            "train": train_stats,
            "validation": val_stats,
            "roundtrip_max_abs_error": parity,
            "test_evaluated": False,
            "runtime_seconds": time.perf_counter() - started,
        }
        mlflow.log_metrics(
            {"validation_" + k: v for k, v in metrics.items()}, dataset=datasets["validation"]
        )
        mlflow.log_metrics(
            {"e2e_validation_" + k: v for k, v in e2e["metrics"].items()},
            dataset=datasets["validation"],
        )
        mlflow.log_metric("roundtrip_max_abs_error", parity)
        mlflow.log_dict(dict(FULL_SCAN_PROTOCOL), "evaluation/protocol.json")
        mlflow.log_dict(dict(result), "evaluation/results.json")
        mlflow.log_dict(
            {"train": train_stats, "validation": val_stats}, "evaluation/candidate_coverage.json"
        )
        mlflow.log_dict(
            {
                name: importlib.metadata.version(name)
                for name in ("catboost", "mlflow", "numpy", "scikit-learn", "pydantic")
            },
            "environment/dependencies.json",
        )
        original_key = os.environ.get("SECRET_SCANNER_FINGERPRINT_KEY")
        os.environ["SECRET_SCANNER_FINGERPRINT_KEY"] = secrets.token_hex(32)
        try:
            pyfunc = mlflow.pyfunc.load_model(model_info.model_uri)
            request = json.dumps(
                {
                    "request_id": "parity",
                    "files": [
                        {"path": "fixture.env", "content": 'password="synthetic-roundtrip-value"'}
                    ],
                }
            )
            import pandas as pd

            predictions = pyfunc.predict(pd.DataFrame({"request_json": [request]}))
            if not isinstance(predictions, list):
                raise TypeError("pyfunc_output")
            prediction = predictions[0]
            direct = (
                build_backend(restored, SecretStr(os.environ["SECRET_SCANNER_FINGERPRINT_KEY"]))
                .scan(
                    ScanRequest.model_validate(
                        {
                            "request_id": "parity",
                            "files": [
                                {
                                    "path": "fixture.env",
                                    "content": 'password="synthetic-roundtrip-value"',
                                }
                            ],
                        }
                    )
                )
                .model_dump(mode="json")
            )
            prediction.pop("duration_ms")
            direct.pop("duration_ms")
            if prediction != direct:
                raise ValueError("pyfunc_parity_failed")
            result["pyfunc_parity"] = True
        finally:
            if original_key is None:
                os.environ.pop("SECRET_SCANNER_FINGERPRINT_KEY", None)
            else:
                os.environ["SECRET_SCANNER_FINGERPRINT_KEY"] = original_key
        mlflow.log_dict(dict(result), "evaluation/results.json")
        (output / "results.json").write_text(json.dumps(result, indent=2))
    return result
