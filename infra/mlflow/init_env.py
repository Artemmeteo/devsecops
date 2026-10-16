"""Generate local service credentials without printing or overwriting them."""

import os
import secrets
from pathlib import Path


def main() -> None:
    target = Path(__file__).with_name(".env")
    content = (
        f"MLFLOW_DB_PASSWORD={secrets.token_hex(32)}\n"
        f"RUSTFS_ACCESS_KEY={secrets.token_hex(12)}\n"
        f"RUSTFS_SECRET_KEY={secrets.token_hex(32)}\n"
        "MLFLOW_HOST_PORT=5001\nRUSTFS_S3_HOST_PORT=9002\nRUSTFS_CONSOLE_HOST_PORT=9003\n"
        "MLFLOW_TRACKING_URI=http://127.0.0.1:5001\n"
    )
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        stream.write(content)
    print("Local credentials created in infra/mlflow/.env (mode 0600)")


if __name__ == "__main__":
    main()
