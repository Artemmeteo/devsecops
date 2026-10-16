"""Idempotent bucket bootstrap, using the same S3 endpoint as MLflow."""

import os

import boto3
from botocore.exceptions import ClientError


def main() -> None:
    client = boto3.client("s3", endpoint_url=os.environ["MLFLOW_S3_ENDPOINT_URL"])
    try:
        client.head_bucket(Bucket="mlflow-artifacts")
    except ClientError as exc:
        if exc.response["ResponseMetadata"]["HTTPStatusCode"] != 404:
            raise RuntimeError("bucket_initialization_failed") from None
        client.create_bucket(Bucket="mlflow-artifacts")
    print("Artifact bucket ready")


if __name__ == "__main__":
    main()
