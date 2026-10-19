import csv
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, NotRequired, TypedDict

from pydantic import Field

from secret_scanner.domain.base import Probability, Sha256, ValueModel
from secret_scanner.infrastructure.data.snapshot import (
    experiment_snapshot,
    log_inputs,
    read_snapshot,
    sha,
)
from secret_scanner.infrastructure.ml.evaluation import PROTOCOL
from secret_scanner.infrastructure.ml.experiments import start_tracking
from secret_scanner.infrastructure.ml.training import BenchmarkResult

type Variant = Literal["B0", "E0", "E1"]

VARIANTS: tuple[Variant, ...] = ("B0", "E0", "E1")


class FrozenConfiguration(ValueModel):
    manifest_sha256: Sha256
    training_run_id: str = Field(pattern=r"^[a-f0-9]{32}$")
    validation_run_id: str = Field(pattern=r"^[a-f0-9]{32}$")
    threshold: Probability


class FreezeManifest(ValueModel):
    schema_version: Literal["frozen-comparison-3.1"] = Field(alias="schema")
    created_at: datetime
    selected_variant: Variant
    criterion: str
    test_used_for_selection: Literal[False]
    test_history: str
    evaluator: str
    profile_scope_sha256: Sha256
    configurations: dict[Variant, FrozenConfiguration]


class FrozenEntry(TypedDict):
    manifest_sha256: str
    training_run_id: str
    validation_run_id: str
    threshold: float


class FrozenSelection(TypedDict):
    schema: Literal["frozen-comparison-3.1"]
    created_at: str
    selected_variant: Variant
    criterion: str
    test_used_for_selection: bool
    test_history: str
    evaluator: str
    profile_scope_sha256: str
    configurations: dict[str, FrozenEntry]
    run_id: NotRequired[str]


class ComparisonRow(TypedDict):
    variant: str
    split: str
    test_fraction: float
    quality_files: int
    candidate_f2: float
    pr_auc: float
    precision: float
    recall: float
    e2e_f2: float
    candidate_recall: float
    profile_seconds: float
    profile_files: int
    profile_unjudged: float
    peak_rss_mib: float
    run_id: str


class ComparisonReport(TypedDict):
    selected_variant: str
    criterion: str
    rows: list[ComparisonRow]
    precision_scope: str
    limitations: list[str]
    quality_scope: str
    test_fraction: float
    test_subset_sha256: str | None
    test_history: str
    resource_scope: str
    profile_scope_sha256: str
    unjudged_scope: str
    external_scanners: str
    run_id: NotRequired[str]


def freeze(root: Path, tracking: str) -> FrozenSelection:
    rows: dict[str, BenchmarkResult] = {
        v: json.loads((root / v / "validation.json").read_text()) for v in VARIANTS
    }
    for variant, row in rows.items():
        if row["variant"] != variant or row["split"] != "validation" or row["test_evaluated"]:
            raise ValueError("invalid_selection_scope")
        if row.get("evaluator_version") != PROTOCOL["version"]:
            raise ValueError("selection_evaluator_mismatch")
        if row["manifest_sha256"] != sha(root / variant / "bundle/manifest.json"):
            raise ValueError("selection_bundle_changed")
    best = max(row["end_to_end"]["metrics"]["f2"] for row in rows.values())
    eligible: list[Variant] = [
        v for v in VARIANTS if rows[v]["end_to_end"]["metrics"]["f2"] >= best - 0.01
    ]
    chosen = min(eligible, key=lambda v: rows[v]["end_to_end"]["metrics"]["runtime_seconds"])
    result: FrozenSelection = {
        "schema": "frozen-comparison-3.1",
        "created_at": datetime.now(UTC).isoformat(),
        "selected_variant": chosen,
        "criterion": "validation end-to-end binary F2; within 0.01 choose lower measured runtime",
        "test_used_for_selection": False,
        "test_history": "test inference starts only after this configuration freeze",
        "evaluator": PROTOCOL["version"],
        "profile_scope_sha256": sha(root / "profile-scope.json"),
        "configurations": {
            v: {
                "manifest_sha256": r["manifest_sha256"],
                "training_run_id": r["training_run_id"],
                "validation_run_id": r["run_id"],
                "threshold": r["threshold"],
            }
            for v, r in rows.items()
        },
    }
    FreezeManifest.model_validate(result)
    destination = root / "frozen-configs.json"
    if destination.exists():
        raise ValueError("selection_already_frozen")
    destination.write_text(json.dumps(result, indent=2))
    import mlflow

    start_tracking(tracking)
    with mlflow.start_run(run_name="select-validation") as run:
        mlflow.set_tags(
            {
                "run_kind": "selection",
                "stage": "03",
                "test_evaluated": "false",
                "selected_variant": chosen,
            }
        )
        mlflow.log_dict(dict(result), "comparison/frozen-configs.json")
        mlflow.log_dict(rows, "comparison/validation.json")
        result["run_id"] = run.info.run_id
    (root / "selection-reference.json").write_text(json.dumps(result, indent=2))
    return result


def check_test_freeze(root: Path, bundle: Path) -> None:
    from secret_scanner.domain.bundle import BundleManifest

    manifest = BundleManifest.model_validate_json((bundle / "manifest.json").read_bytes())
    payload = (root / "frozen-configs.json").read_bytes()
    FreezeManifest.model_validate_json(payload)
    frozen: FrozenSelection = json.loads(payload)
    if frozen["profile_scope_sha256"] != sha(root / "profile-scope.json"):
        raise ValueError("frozen_profile_scope_changed")
    if manifest.variant is None:
        raise ValueError("test_configuration_not_frozen")
    entry = frozen["configurations"][manifest.variant]
    if (
        entry["manifest_sha256"] != sha(bundle / "manifest.json")
        or entry["threshold"] != manifest.thresholds.secret_min
        or frozen["test_used_for_selection"]
    ):
        raise ValueError("test_configuration_not_frozen")


def comparison(root: Path, tracking: str) -> ComparisonReport:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    payload = (root / "frozen-configs.json").read_bytes()
    FreezeManifest.model_validate_json(payload)
    frozen: FrozenSelection = json.loads(payload)
    rows: list[ComparisonRow] = []
    test_scopes: set[tuple[float, str | None]] = set()
    for variant in VARIANTS:
        check_test_freeze(root, root / variant / "bundle")
        for split in ["validation", "test"]:
            row: BenchmarkResult = json.loads((root / variant / (split + ".json")).read_text())
            if row["manifest_sha256"] != frozen["configurations"][variant]["manifest_sha256"]:
                raise ValueError("comparison_bundle_mismatch")
            if split == "test":
                test_scopes.add((row.get("test_fraction", 1.0), row.get("test_subset_sha256")))
            rows.append(
                {
                    "variant": variant,
                    "split": split,
                    "test_fraction": row.get("test_fraction", 1.0),
                    "quality_files": row["end_to_end"]["scope"]["full_source_files"],
                    "candidate_f2": row["candidate"]["f2"],
                    "pr_auc": row["candidate"]["pr_auc"],
                    "precision": row["end_to_end"]["metrics"]["precision"],
                    "recall": row["end_to_end"]["metrics"]["recall"],
                    "e2e_f2": row["end_to_end"]["metrics"]["f2"],
                    "candidate_recall": row["end_to_end"]["metrics"]["candidate_recall"],
                    "profile_seconds": row["end_to_end"]["metrics"]["runtime_seconds"],
                    "profile_files": row["end_to_end"]["scope"]["profile_files"],
                    "profile_unjudged": row["end_to_end"]["full_file_profile"]["metrics"][
                        "unjudged"
                    ],
                    "peak_rss_mib": row["end_to_end"]["metrics"]["peak_rss_mib"],
                    "run_id": row["run_id"],
                }
            )
    if len(test_scopes) != 1:
        raise ValueError("comparison_test_scope_mismatch")
    test_fraction, test_subset_sha256 = next(iter(test_scopes))
    if test_subset_sha256 is not None and test_subset_sha256 != sha(root / "test-subset.json"):
        raise ValueError("comparison_test_subset_changed")
    output = root / "comparison"
    output.mkdir(exist_ok=False)
    with (output / "metrics.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    report: ComparisonReport = {
        "selected_variant": frozen["selected_variant"],
        "criterion": frozen["criterion"],
        "rows": rows,
        "precision_scope": (
            "judged one-to-one annotated overlaps only; additional findings unjudged"
        ),
        "limitations": [
            "CredData obtained 318/337 repositories; obfuscated and incomplete annotations",
            "binary detector confidence does not imply credential validity",
            (
                "single local complete-file profile measurement with embedding cache disabled; "
                "RSS includes dataset and metric objects"
            ),
        ],
        "quality_scope": (
            "all judged annotations on evaluated original files, including extractor misses"
        ),
        "test_fraction": test_fraction,
        "test_subset_sha256": test_subset_sha256,
        "test_history": (
            json.loads((root / "test-subset.json").read_text())["test_history"]
            if test_subset_sha256
            else frozen["test_history"]
        ),
        "resource_scope": "complete pipeline on reported profile_files per split",
        "profile_scope_sha256": frozen["profile_scope_sha256"],
        "unjudged_scope": (
            "complete profile files only; exhaustive corpus-wide ML findings not computed"
        ),
        "external_scanners": "excluded; no reports or outputs included",
    }
    (output / "results.json").write_text(json.dumps(report, indent=2))
    figure, axes = plt.subplots(1, 3, figsize=(13, 4))
    for split, marker in [("validation", "o"), ("test", "s")]:
        subset = [r for r in rows if r["split"] == split]
        quality_label = (
            "validation (full)" if split == "validation" else f"test ({test_fraction:.0%} files)"
        )
        runtime_label = f"{split} ({subset[0]['profile_files']} files)"
        axes[0].plot(VARIANTS, [r["e2e_f2"] for r in subset], marker=marker, label=quality_label)
        axes[1].plot(
            VARIANTS, [r["candidate_f2"] for r in subset], marker=marker, label=quality_label
        )
        axes[2].plot(
            VARIANTS, [r["profile_seconds"] for r in subset], marker=marker, label=runtime_label
        )
    for ax, title in zip(
        axes,
        ["End-to-end binary F2", "Candidate binary F2", "Full file profile (seconds)"],
        strict=True,
    ):
        ax.set_title(title)
        ax.legend()
        ax.grid(alpha=0.2)
    figure.tight_layout()
    figure.savefig(output / "comparison.png")
    plt.close(figure)
    ref, _ = experiment_snapshot(root, tracking)
    records, _ = read_snapshot(Path(ref["local_snapshot"]), ref["digest"])
    import mlflow

    start_tracking(tracking)
    with mlflow.start_run(run_name="compare-test") as run:
        log_inputs(records, ref["snapshot_uri"], ref["digest"])
        mlflow.set_tags(
            {
                "run_kind": "comparison",
                "stage": "03",
                "selected_variant": frozen["selected_variant"],
                "test_evaluated": "true",
            }
        )
        mlflow.log_artifacts(str(output), "comparison")
        mlflow.log_dict(dict(frozen), "comparison/frozen-configs.json")
        report["run_id"] = run.info.run_id
    (root / "comparison-reference.json").write_text(json.dumps(report, indent=2))
    return report
