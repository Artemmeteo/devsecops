"""Set the DSN in the environment, never argv or logs."""

import os
from urllib.parse import quote


def main() -> None:
    password = quote(os.environ["MLFLOW_DB_PASSWORD"], safe="")
    os.environ["MLFLOW_BACKEND_STORE_URI"] = (
        f"postgresql+psycopg2://mlflow:{password}@postgres:5432/mlflow"
    )
    os.execv(  # noqa: S606 - fixed executable and arguments, credentials only in env
        "/opt/mlflow/.venv/bin/mlflow",
        [
            "mlflow",
            "server",
            "--host",
            "0.0.0.0",  # noqa: S104 - container; host port binds only to loopback
            "--port",
            "5000",
            "--workers",
            "1",
            "--serve-artifacts",
            "--artifacts-destination",
            "s3://mlflow-artifacts",
            "--allowed-hosts",
            "localhost:*,127.0.0.1:*,mlflow:5000,host.docker.internal:5001",
            "--cors-allowed-origins",
            "http://localhost:5001,http://127.0.0.1:5001",
        ],
    )


if __name__ == "__main__":
    main()
