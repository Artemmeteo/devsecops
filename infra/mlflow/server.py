import os
from urllib.parse import quote


def main() -> None:
    host_port = int(os.environ.get("MLFLOW_HOST_PORT", "5001"))
    if not 1 <= host_port <= 65535:
        raise ValueError("invalid_mlflow_host_port")
    password = quote(os.environ["MLFLOW_DB_PASSWORD"], safe="")
    os.environ["MLFLOW_BACKEND_STORE_URI"] = (
        f"postgresql+psycopg2://mlflow:{password}@postgres:5432/mlflow"
    )
    os.execv(  # noqa: S606
        "/opt/mlflow/.venv/bin/mlflow",
        [
            "mlflow",
            "server",
            "--host",
            "0.0.0.0",  # noqa: S104
            "--port",
            "5000",
            "--workers",
            "1",
            "--serve-artifacts",
            "--artifacts-destination",
            "s3://mlflow-artifacts",
            "--allowed-hosts",
            f"localhost:*,127.0.0.1:*,mlflow:5000,host.docker.internal:{host_port}",
            "--cors-allowed-origins",
            f"http://localhost:{host_port},http://127.0.0.1:{host_port}",
        ],
    )


if __name__ == "__main__":
    main()
