import argparse
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
from mlflow import MlflowClient


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tracking-uri", default="http://127.0.0.1:5001")
    parser.add_argument("--name", default="agenticsec-secret-detector")
    parser.add_argument("--first", required=True)
    parser.add_argument("--second", required=True)
    parser.add_argument("--restore", required=True)
    parser.add_argument("--port", type=int, default=18001)
    args = parser.parse_args()
    registry = MlflowClient(tracking_uri=args.tracking_uri, registry_uri=args.tracking_uri)
    original = registry.get_model_version_by_alias(args.name, "champion").version
    for version in (args.first, args.second, args.restore):
        if registry.get_model_version(args.name, version).status != "READY":
            raise RuntimeError("version_not_ready")
    run = registry.create_run(
        registry.get_experiment_by_name("AgenticSec / Secret Detection").experiment_id,
        tags={
            "mlflow.runName": "runtime-alias-verification",
            "run_kind": "deployment_verification",
        },
    )
    registry.log_param(run.info.run_id, "previous_champion", original)
    registry.log_param(run.info.run_id, "restored_champion", args.restore)
    process = None
    success = False
    with tempfile.TemporaryDirectory(prefix="scanner-runtime-smoke-") as directory:
        env = {
            k: v
            for k, v in os.environ.items()
            if k not in {"PYTHONPATH", "PYTHONHOME"} and not k.startswith("SECRET_SCANNER_")
        }
        env.update(
            SECRET_SCANNER_BACKEND="custom",  # noqa: S106
            SECRET_SCANNER_MLFLOW_TRACKING_URI=args.tracking_uri,
            SECRET_SCANNER_FINGERPRINT_KEY=secrets.token_hex(32),
            SECRET_SCANNER_DEVICE="cpu",  # noqa: S106
            SECRET_SCANNER_MODEL_NAME=args.name,
            HF_HUB_OFFLINE="1",
            TRANSFORMERS_OFFLINE="1",
            HF_HOME=directory + "/hf",
            MLFLOW_ENABLE_ARTIFACTS_PROGRESS_BAR="false",
        )
        client = httpx.Client(
            base_url=f"http://127.0.0.1:{args.port}", timeout=130, trust_env=False
        )

        def start() -> subprocess.Popen:
            log = Path(directory) / "server.log"
            with log.open("ab") as stream:
                child = subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "uvicorn",
                        "--factory",
                        "secret_scanner.presentation.http.app:create_app",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(args.port),
                        "--workers",
                        "1",
                        "--no-access-log",
                    ],
                    cwd=directory,
                    env=env,
                    stdout=stream,
                    stderr=stream,
                )
            deadline = time.monotonic() + 180
            while child.poll() is None and time.monotonic() < deadline:
                try:
                    if client.get("/readyz", timeout=2).status_code == 200:
                        return child
                except httpx.HTTPError:
                    pass
                time.sleep(0.2)
            child.terminate()
            child.wait(timeout=15)
            raise RuntimeError("real_server_startup_failed")

        def check(version: str) -> None:
            info = client.get("/model-info").json()
            if info["backend"]["model"]["version"] != version:
                raise RuntimeError("loaded_version_mismatch")
            payload = {
                "request_id": "live-smoke",
                "files": [{"path": "example.env", "content": 'password="SyntheticOnlyValue42"'}],
            }
            response = client.post("/process", json=payload)
            data = response.json()
            if (
                response.status_code != 200
                or data["status"] != "completed"
                or data["backend"]["model"]["version"] != version
            ):
                raise RuntimeError("real_inference_failed")
            if "SyntheticOnlyValue42" in response.text:
                raise RuntimeError("redaction_failed")
            print(
                json.dumps(
                    {
                        "loaded_version": version,
                        "variant": info["variant"],
                        "status": data["status"],
                        "findings": len(data["findings"]),
                    }
                ),
                flush=True,
            )

        try:
            registry.set_registered_model_alias(args.name, "champion", args.first)
            process = start()
            check(args.first)
            registry.set_registered_model_alias(args.name, "champion", args.second)
            check(args.first)
            process.terminate()
            process.wait(timeout=150)
            process = start()
            check(args.second)
            success = True
        finally:
            if process is not None and process.poll() is None:
                process.terminate()
                process.wait(timeout=150)
            client.close()
            registry.set_registered_model_alias(args.name, "champion", args.restore)
            registry.set_terminated(run.info.run_id, "FINISHED" if success else "FAILED")
    print(
        json.dumps(
            {
                "restart_pin_verified": success,
                "champion": args.restore,
                "audit_run_id": run.info.run_id,
            }
        )
    )


if __name__ == "__main__":
    main()
