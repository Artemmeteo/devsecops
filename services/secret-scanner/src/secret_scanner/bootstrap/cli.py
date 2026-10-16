"""Offline stage-2 commands; fixed error messages and private local outputs."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from secret_scanner.infrastructure.data.importers import import_creddata, import_secretbench
from secret_scanner.infrastructure.data.snapshot import (
    fetch_snapshot,
    log_inputs,
    read_snapshot,
    sha,
    write_snapshot,
)
from secret_scanner.infrastructure.data.split import split_records
from secret_scanner.infrastructure.ml.experiments import eda, start_tracking, train


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(prog="secret-scanner")
    result.add_argument("--tracking-uri", default="http://127.0.0.1:5001")
    commands = result.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare")
    prepare.add_argument("--creddata", type=Path, required=True)
    prepare.add_argument("--secretbench-export", type=Path)
    prepare.add_argument("--secretbench-files", type=Path)
    prepare.add_argument("--secretbench-revision")
    prepare.add_argument("--column-base", type=int, choices=(0, 1))
    prepare.add_argument("--end-inclusive", action="store_true")
    prepare.add_argument("--bracket-wrapped", action="store_true")
    prepare.add_argument("--output", type=Path, required=True)
    prepare.add_argument("--seed", type=int, default=20261016)
    for name in ("eda", "train", "evaluate", "split"):
        command = commands.add_parser(name)
        command.add_argument("--snapshot-uri", required=True)
        command.add_argument("--digest", required=True)
        command.add_argument("--cache", type=Path, default=Path(".local/cache"))
        command.add_argument("--output", type=Path, required=True)
        if name == "evaluate":
            command.add_argument("--bundle", type=Path, required=True)
            command.add_argument("--split", choices=("validation", "test"), default="validation")
            command.add_argument("--disable-bypass", action="store_true")
    return result


def execute(args: argparse.Namespace) -> dict[str, Any]:
    if args.command == "prepare":
        revision = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],  # noqa: S607
            cwd=args.creddata,
            text=True,
        ).strip()
        records, files = import_creddata(args.creddata, revision)
        sources = [
            {
                "source": "creddata",
                "revision": revision,
                "metadata_sha256": hashlib.sha256(
                    b"".join(p.read_bytes() for p in sorted((args.creddata / "meta").glob("*.csv")))
                ).hexdigest(),
                "snapshot_json_sha256": sha(args.creddata / "snapshot.json"),
                "acquisition": json.loads((args.creddata / "acquisition.json").read_text()),
                "method": (
                    "codeload zip at snapshot commit; FileID SHA256(path)[:8]; upstream "
                    "obfuscate_creds noise=0; archive cap=64MiB; member cap=32MiB; no execution "
                    "of corpus code"
                ),
            }
        ]
        if args.secretbench_export:
            if (
                args.column_base is None
                or not args.secretbench_files
                or not args.secretbench_revision
            ):
                raise ValueError("secretbench_explicit_coordinates_and_revision_required")
            extra, extra_files = import_secretbench(
                args.secretbench_export,
                args.secretbench_files,
                args.secretbench_revision,
                column_base=args.column_base,
                end_inclusive=args.end_inclusive,
                bracket_wrapped=args.bracket_wrapped,
            )
            records.extend(extra)
            files.update(extra_files)
            sources.append(
                {
                    "source": "secretbench",
                    "revision": args.secretbench_revision,
                    "export_sha256": sha(args.secretbench_export),
                }
            )
        records, split = split_records(records, files, args.seed)
        metadata = {
            "sources": sources,
            "lineage": [
                {"step": "upstream_source", "revisions": [s["revision"] for s in sources]},
                {"step": "upstream_obfuscation", "version": revision, "noise": 0},
                {"step": "canonicalize", "version": "canonical-2.1"},
                {"step": "label_mapping", "version": "labels-2.1"},
                {"step": "repository_dedup_split", "version": split["version"], "seed": args.seed},
            ],
            "source_policy": (
                "incomplete annotation; obfuscated positives; X uncertain; public identifier "
                "conflicts excluded; types unconfirmed"
            ),
            "secretbench": (
                "requires authorized BigQuery JSONL and Files export; GitHub alone insufficient"
            ),
        }
        path, digest = write_snapshot(args.output / "snapshots", records, files, split, metadata)
        mlflow = start_tracking(args.tracking_uri)
        with mlflow.start_run(run_name="stage02-dataset") as run:
            mlflow.log_artifacts(str(path), "snapshot-" + digest)
            uri = f"runs:/{run.info.run_id}/snapshot-{digest}"
            mlflow.log_dict(
                {
                    "sources": sources,
                    "transformations": metadata["lineage"],
                    "derived_snapshot_sha256": digest,
                    "parent_source_revisions": [source["revision"] for source in sources],
                },
                "lineage.json",
            )
            mlflow.log_params(
                {
                    "snapshot_sha256": digest,
                    "source_revision": revision,
                    "split_seed": args.seed,
                    "stage": "02",
                }
            )
            log_inputs(records, uri, digest)
            result = {
                "snapshot_uri": uri,
                "digest": digest,
                "local_snapshot": str(path.resolve()),
                "run_id": run.info.run_id,
                "annotations": len(records),
                "files": len(files),
            }
        (args.output / "dataset-reference.json").write_text(json.dumps(result, indent=2))
        return result
    snapshot = fetch_snapshot(args.snapshot_uri, args.digest, args.cache, args.tracking_uri)
    if args.command == "eda":
        return eda(snapshot, args.digest, args.snapshot_uri, args.tracking_uri, args.output)
    if args.command == "train":
        return train(
            snapshot,
            args.digest,
            args.snapshot_uri,
            args.tracking_uri,
            args.output,
            Path(__file__).resolve().parents[3],
        )
    records, files = read_snapshot(snapshot, args.digest)
    if args.command == "split":
        existing = json.loads((snapshot / "split.json").read_text())
        rebuilt, audit = split_records(records, files, existing["seed"])
        if audit != existing or [(r.sample_id, r.split, r.dedup_group) for r in records] != [
            (r.sample_id, r.split, r.dedup_group) for r in rebuilt
        ]:
            raise ValueError("split_reproduction_failed")
        args.output.mkdir(parents=True, exist_ok=True)
        (args.output / "split.json").write_text(json.dumps(audit, indent=2))
        return {"split_reproduced": True, "group_leakage": 0, "digest": args.digest}
    from secret_scanner.infrastructure.extraction.features import HandcraftedFeatures
    from secret_scanner.infrastructure.ml.b0 import load_bundle
    from secret_scanner.infrastructure.ml.evaluation import PROTOCOL, candidate_metrics
    from secret_scanner.infrastructure.ml.experiments import evaluate_files, fixed_candidates

    scorer, manifest = load_bundle(args.bundle)
    if args.digest not in manifest.provenance.dataset_fingerprints:
        raise ValueError("evaluation_snapshot_mismatch")
    mlflow = start_tracking(args.tracking_uri)
    with mlflow.start_run(run_name="stage02-evaluate-" + args.split) as run:
        log_inputs(records, args.snapshot_uri, args.digest)
        mlflow.log_params(
            {
                "test_evaluated": args.split == "test",
                "split": args.split,
                "snapshot_sha256": args.digest,
                "model_training_run": manifest.provenance.training_run_id,
                "bypass_enabled": not args.disable_bypass,
            }
        )
        candidates, labels, stats = fixed_candidates(records, files, args.split)
        scores = scorer.probabilities(HandcraftedFeatures().extract(candidates))
        result = {
            "fixed": candidate_metrics(labels, scores, scorer.thresholds.secret_min),
            "end_to_end": evaluate_files(
                records, files, args.split, scorer, bypass_enabled=not args.disable_bypass
            ),
            "candidate_stats": stats,
            "split": args.split,
            "test_evaluated": args.split == "test",
        }
        mlflow.log_dict(PROTOCOL, "evaluation/protocol.json")
        mlflow.log_dict(result, "evaluation/results.json")
        mlflow.log_metrics(result["fixed"])
        result["run_id"] = run.info.run_id
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "results.json").write_text(json.dumps(result, indent=2))
    return result


def main() -> None:
    os.umask(0o077)
    args = parser().parse_args()
    try:
        result = execute(args)
    except Exception:  # noqa: BLE001 - never print input, ctx, path, third-party exception or traceback
        print(json.dumps({"error": "stage02_operation_failed"}), file=sys.stderr)
        raise SystemExit(1) from None
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
