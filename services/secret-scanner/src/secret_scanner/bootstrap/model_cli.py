import argparse
import json
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from secret_scanner.infrastructure.registry.mlflow import use_artifact_proxy

if TYPE_CHECKING:
    from secret_scanner.infrastructure.ml.comparison import ComparisonReport, FrozenSelection
    from secret_scanner.infrastructure.ml.training import BenchmarkResult, HybridTrainResult
    from secret_scanner.infrastructure.registry.promotion import (
        LoadedVersion,
        PromotionAudit,
        RegisteredVersion,
    )

    type ModelCommandResult = (
        FrozenSelection
        | ComparisonReport
        | HybridTrainResult
        | BenchmarkResult
        | RegisteredVersion
        | LoadedVersion
        | PromotionAudit
    )


def main() -> None:
    os.umask(0o077)
    use_artifact_proxy()
    parser = argparse.ArgumentParser(prog="secret-scanner")
    parser.add_argument(
        "command",
        choices=[
            "train-hybrid",
            "benchmark",
            "register",
            "promote",
            "load-version",
            "freeze",
            "comparison",
        ],
    )
    parser.add_argument("--tracking-uri", default="http://127.0.0.1:5001")
    parser.add_argument("--root", type=Path, default=Path(".local/experiments"))
    parser.add_argument("--variant", choices=["E0", "E1"])
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--disable-bypass", action="store_true")
    parser.add_argument("--test-fraction", type=float, default=1.0)
    parser.add_argument("--split", choices=["validation", "test"], default="validation")
    parser.add_argument("--device", choices=["auto", "cpu", "mps", "cuda"], default="auto")
    parser.add_argument("--name", default="agenticsec-secret-detector")
    parser.add_argument("--version")
    parser.add_argument("--validation-run")
    parser.add_argument(
        "--reason",
        choices=["validation_quality", "resource_preference", "rollback"],
        default="validation_quality",
    )
    parser.add_argument("--min-f2", type=float, default=0.65)
    parser.add_argument("--max-rss-mib", type=float, default=4000)
    parser.add_argument("--max-e2e-seconds", type=float, default=7200)
    parser.add_argument("--output", type=Path, default=Path(".local/registry-load"))
    args = parser.parse_args()
    try:
        result = run(args)
    except Exception:  # noqa: BLE001
        print(json.dumps({"error": "model_operation_failed"}), file=sys.stderr)
        raise SystemExit(1) from None
    print(json.dumps(result, indent=2))


def run(args: argparse.Namespace) -> ModelCommandResult:
    from secret_scanner.infrastructure.ml.comparison import comparison, freeze
    from secret_scanner.infrastructure.ml.training import benchmark, train_hybrid
    from secret_scanner.infrastructure.registry.promotion import (
        PromotionCriteria,
        load_version,
        promote,
        register,
    )

    if args.command == "freeze":
        result = freeze(args.root, args.tracking_uri)
    elif args.command == "comparison":
        result = comparison(args.root, args.tracking_uri)
    elif args.command == "train-hybrid":
        if args.variant is None:
            raise ValueError("variant_required")
        result = train_hybrid(
            args.root, args.variant, args.tracking_uri, Path(__file__).resolve().parents[3]
        )
    elif args.command == "benchmark":
        if args.bundle is None:
            raise ValueError("bundle_required")
        from secret_scanner.bootstrap.settings import resolve_device

        result = benchmark(
            args.bundle,
            args.root,
            args.split,
            args.tracking_uri,
            resolve_device(args.device),
            bypass_enabled=not args.disable_bypass,
            test_fraction=args.test_fraction,
        )
    elif args.command == "register":
        if args.bundle is None or args.validation_run is None:
            raise ValueError("bundle_validation_run_required")
        result = register(args.tracking_uri, args.bundle, args.validation_run, args.name)
    elif args.command == "load-version":
        if args.version is None:
            raise ValueError("explicit_version_required")
        result = load_version(args.tracking_uri, args.name, args.version, args.output)
    else:
        if args.version is None:
            raise ValueError("explicit_version_required")
        result = promote(
            args.tracking_uri,
            args.name,
            args.version,
            PromotionCriteria(
                min_validation_f2=args.min_f2,
                max_peak_rss_mib=args.max_rss_mib,
                max_e2e_seconds=args.max_e2e_seconds,
            ),
            args.reason,
        )
    return result


if __name__ == "__main__":
    main()
