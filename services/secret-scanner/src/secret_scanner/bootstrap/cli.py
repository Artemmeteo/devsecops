import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, TypedDict

from secret_scanner.infrastructure.data.importers import import_creddata
from secret_scanner.infrastructure.data.snapshot import (
    DatasetReference,
    SnapshotMetadata,
    SourceRecord,
    assign_dataset_version,
    fetch_snapshot,
    log_inputs,
    read_snapshot,
    sha,
    write_snapshot,
)
from secret_scanner.infrastructure.data.split import split_records
from secret_scanner.infrastructure.ml.experiments import (
    B0Config,
    B0TrainResult,
    EdaResult,
    eda,
    start_tracking,
    train,
)
from secret_scanner.infrastructure.registry.mlflow import use_artifact_proxy

if TYPE_CHECKING:
    from secret_scanner.infrastructure.ml.tuning import B0TuningResult


class SplitCheck(TypedDict):
    split_reproduced: bool
    group_leakage: int
    digest: str


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(prog="secret-scanner", allow_abbrev=False)
    result.add_argument("--tracking-uri", default="http://127.0.0.1:5001")
    commands = result.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare")
    prepare.add_argument("--creddata", type=Path, required=True)
    prepare.add_argument("--output", type=Path, required=True)
    prepare.add_argument("--seed", type=int, default=20261016)
    for name in ("eda", "train", "tune-b0", "split"):
        command = commands.add_parser(name)
        command.add_argument("--snapshot-uri", required=True)
        command.add_argument("--digest", required=True)
        command.add_argument("--cache", type=Path, default=Path(".local/cache"))
        command.add_argument("--output", type=Path, required=True)
        if name == "train":
            command.add_argument("--iterations", type=int, default=250)
            command.add_argument("--depth", type=int, default=6)
            command.add_argument("--learning-rate", type=float, default=0.06)
            command.add_argument("--class-weights", choices=("none", "balanced"), default="none")
        if name == "tune-b0":
            command.add_argument("--n-trials", type=int, default=20)
            command.add_argument("--seed", type=int, default=20261016)
            command.add_argument("--timeout", type=float)
            command.add_argument("--min-validation-f2", type=float, default=0.65)
    return result


def execute(
    args: argparse.Namespace,
) -> DatasetReference | EdaResult | B0TrainResult | B0TuningResult | SplitCheck:
    if args.command == "prepare":
        revision = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],  # noqa: S607
            cwd=args.creddata,
            text=True,
        ).strip()
        records, files = import_creddata(args.creddata, revision)
        sources: list[SourceRecord] = [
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
        records, split = split_records(records, files, args.seed)
        metadata: SnapshotMetadata = {
            "sources": sources,
            "lineage": [
                {"step": "upstream_source", "revisions": [s["revision"] for s in sources]},
                {"step": "upstream_obfuscation", "version": revision, "noise": 0},
                {"step": "canonicalize", "version": "canonical-2.1"},
                {"step": "label_mapping", "version": "labels-3.1"},
                {"step": "repository_dedup_split", "version": split["version"], "seed": args.seed},
            ],
            "source_policy": (
                "incomplete annotation; obfuscated positives; X uncertain; public identifier "
                "conflicts excluded; types unconfirmed"
            ),
            "dataset_policy": "CredData only; other dataset sources disabled",
        }
        path, digest = write_snapshot(args.output / "snapshots", records, files, split, metadata)
        import mlflow

        start_tracking(args.tracking_uri)
        version = assign_dataset_version(digest)
        with mlflow.start_run(run_name=f"data-snapshot-{version}") as run:
            mlflow.set_tags(
                {
                    "run_kind": "dataset",
                    "stage": "02",
                    "dataset_version": version,
                    "snapshot_sha256": digest,
                }
            )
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
            result: DatasetReference = {
                "snapshot_uri": uri,
                "digest": digest,
                "dataset_version": version,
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
    if args.command == "tune-b0":
        from secret_scanner.infrastructure.ml.tuning import B0TuningConfig, tune_b0

        return tune_b0(
            snapshot,
            args.digest,
            args.snapshot_uri,
            args.tracking_uri,
            args.output,
            Path(__file__).resolve().parents[3],
            B0TuningConfig(
                n_trials=args.n_trials,
                seed=args.seed,
                timeout=args.timeout,
                min_validation_f2=args.min_validation_f2,
            ),
        )
    if args.command == "train":
        return train(
            snapshot,
            args.digest,
            args.snapshot_uri,
            args.tracking_uri,
            args.output,
            Path(__file__).resolve().parents[3],
            B0Config(
                iterations=args.iterations,
                depth=args.depth,
                learning_rate=args.learning_rate,
                class_weights=args.class_weights,
            ),
        )
    records, files = read_snapshot(snapshot, args.digest)
    existing = json.loads((snapshot / "split.json").read_text())
    rebuilt, audit = split_records(records, files, existing["seed"])
    if audit != existing or [(r.sample_id, r.split, r.dedup_group) for r in records] != [
        (r.sample_id, r.split, r.dedup_group) for r in rebuilt
    ]:
        raise ValueError("split_reproduction_failed")
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "split.json").write_text(json.dumps(audit, indent=2))
    return {"split_reproduced": True, "group_leakage": 0, "digest": args.digest}


def command_name(argv: list[str]) -> str | None:
    index = 0
    while index < len(argv):
        argument = argv[index]
        if argument == "--tracking-uri":
            index += 2
        elif argument.startswith("--tracking-uri="):
            index += 1
        else:
            return argument
    return None


def failure(command: str, error: Exception) -> str:
    message = str(error)
    reason = message if re.fullmatch(r"[a-z][a-z0-9_]{2,63}", message) else None
    return json.dumps({"error": "command_failed", "command": command, "reason": reason})


def main() -> None:
    os.umask(0o077)
    use_artifact_proxy()
    if command_name(sys.argv[1:]) in {
        "benchmark",
        "register",
        "promote",
        "load-version",
        "freeze",
        "comparison",
    }:
        from secret_scanner.bootstrap.model_cli import main as model_main

        model_main()
        return
    args = parser().parse_args()
    try:
        result = execute(args)
    except Exception as error:  # noqa: BLE001
        print(failure(args.command, error), file=sys.stderr)
        raise SystemExit(1) from None
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
