import argparse
import json
import os
import secrets
import tempfile
from pathlib import Path

from pydantic import SecretStr

from secret_scanner.domain.models import ScanRequest, SourceFile
from secret_scanner.infrastructure.clients.http import request_payload
from secret_scanner.infrastructure.ml.b0 import build_backend
from secret_scanner.infrastructure.ml.bundles import load
from secret_scanner.infrastructure.registry.mlflow import (
    MlflowModelLoader,
    MlflowModelRegistry,
    use_artifact_proxy,
)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tracking-uri", default="http://127.0.0.1:5001")
    parser.add_argument("--name", default="agenticsec-secret-detector")
    parser.add_argument("--version", required=True)
    parser.add_argument("--pyfunc", action="store_true")
    args = parser.parse_args()
    use_artifact_proxy()
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["TRANSFORMERS_OFFLINE"] = "1"
    key = secrets.token_hex(32)
    os.environ["SECRET_SCANNER_FINGERPRINT_KEY"] = key
    with tempfile.TemporaryDirectory(prefix="registry-verify-") as temporary:
        model = MlflowModelRegistry(args.tracking_uri).resolve(args.name, version=args.version)
        downloaded = MlflowModelLoader(args.tracking_uri).download(model, Path(temporary))
        scorer, manifest = load(downloaded.directory)
        request = ScanRequest(
            request_id="serialization-smoke",
            files=(
                SourceFile(
                    path="fixture.env", content=SecretStr('password="SyntheticParityValue42"')
                ),
            ),
        )
        backend = build_backend(scorer, SecretStr(key))
        expected = backend.scan(request).model_dump(mode="json", exclude={"duration_ms"})
        if expected["status"] != "completed":
            raise RuntimeError("native_smoke_failed")
        if hasattr(scorer, "encoder"):
            scorer.encoder.close()
        del backend, scorer
        if args.pyfunc:
            import mlflow
            import pandas as pd

            mlflow.set_tracking_uri(args.tracking_uri)
            wrapper = mlflow.pyfunc.load_model(f"models:/{args.name}/{args.version}")
            for _ in range(2):
                result = wrapper.predict(
                    pd.DataFrame({"request_json": [json.dumps(request_payload(request))]})
                )[0]
                result.pop("duration_ms")
                if result != expected:
                    raise RuntimeError("pyfunc_parity_failed")
        print(
            json.dumps(
                {
                    "version": args.version,
                    "variant": manifest.variant,
                    "native": "passed",
                    "pyfunc": "passed" if args.pyfunc else "not_requested",
                }
            )
        )


if __name__ == "__main__":
    main()
