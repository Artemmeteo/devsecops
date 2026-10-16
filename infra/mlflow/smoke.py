"""Safe round trip through artifact proxy; clients need no S3 credentials."""

import argparse
import json
import tempfile
from pathlib import Path

from mlflow import MlflowClient

PAYLOAD = "AgenticSec stage 1 infrastructure smoke. No source code or credentials.\n"


def verify(client: MlflowClient, run_id: str) -> None:
    run = client.get_run(run_id)
    if run.data.params.get("stage") != "01" or run.data.metrics.get("smoke") != 1.0:
        raise RuntimeError("metadata_roundtrip_failed")
    if not run.info.artifact_uri.startswith("mlflow-artifacts:/"):
        raise RuntimeError("artifact_proxy_not_enabled")
    with tempfile.TemporaryDirectory() as target:
        artifact = client.download_artifacts(run_id, "safe.txt", target)
        if Path(artifact).read_text() != PAYLOAD:
            raise RuntimeError("artifact_roundtrip_failed")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tracking-uri", default="http://127.0.0.1:5001")
    parser.add_argument("--run-id")
    parser.add_argument("--state-file", type=Path)
    args = parser.parse_args()
    client = MlflowClient(tracking_uri=args.tracking_uri)
    run_id = args.run_id
    if run_id is None:
        experiment = client.get_experiment_by_name("agenticsec-stage01-smoke")
        experiment_id = (
            experiment.experiment_id
            if experiment
            else client.create_experiment("agenticsec-stage01-smoke")
        )
        run_id = client.create_run(experiment_id).info.run_id
        client.log_param(run_id, "stage", "01")
        client.log_metric(run_id, "smoke", 1.0)
        with tempfile.TemporaryDirectory() as target:
            artifact = Path(target) / "safe.txt"
            artifact.write_text(PAYLOAD)
            client.log_artifact(run_id, str(artifact))
        client.set_terminated(run_id)
    verify(client, run_id)
    result = {"status": "passed", "run_id": run_id, "artifact_proxy": True}
    if args.state_file:
        args.state_file.write_text(json.dumps(result) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
