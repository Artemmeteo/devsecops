import gzip
import hashlib
import json
import re
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Literal, NotRequired, TypedDict

from pydantic import JsonValue

from secret_scanner.domain.dataset import CanonicalSample, SnapshotManifest
from secret_scanner.infrastructure.data.labels import LABEL_POLICY
from secret_scanner.infrastructure.data.split import SplitAudit
from secret_scanner.infrastructure.registry.mlflow import validate_tracking_uri

if TYPE_CHECKING:
    from mlflow.data.pandas_dataset import PandasDataset


class SourceRecord(TypedDict):
    source: Literal["creddata"]
    revision: str
    metadata_sha256: str
    snapshot_json_sha256: str
    acquisition: JsonValue
    method: str


class LineageStep(TypedDict):
    step: str
    version: NotRequired[str]
    revisions: NotRequired[list[str]]
    noise: NotRequired[int]
    seed: NotRequired[int]


class SnapshotMetadata(TypedDict):
    sources: list[SourceRecord]
    lineage: list[LineageStep]
    source_policy: str
    dataset_policy: str


class DatasetReference(TypedDict):
    snapshot_uri: str
    digest: str
    dataset_version: str
    local_snapshot: str
    run_id: str
    annotations: int
    files: int


def json_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def sha(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_snapshot(
    root: Path,
    records: list[CanonicalSample],
    files: dict[str, str],
    split: SplitAudit,
    metadata: SnapshotMetadata,
) -> tuple[Path, str]:
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    staging = Path(tempfile.mkdtemp(dir=root, prefix="pending-"))
    payload = []
    for r in records:
        row = r.model_dump(mode="json")
        row.update(raw_value=r.raw_value.get_secret_value(), context=r.context.get_secret_value())
        payload.append(json_bytes(row))
    (staging / "records.jsonl.gz").write_bytes(gzip.compress(b"\n".join(payload), mtime=0))
    (staging / "files.jsonl.gz").write_bytes(
        gzip.compress(
            b"\n".join(
                json_bytes({"path": path, "content": text}) for path, text in sorted(files.items())
            ),
            mtime=0,
        )
    )
    for name, value in [
        ("split.json", split),
        ("metadata.json", metadata),
        ("labels.json", LABEL_POLICY),
    ]:
        (staging / name).write_bytes(json_bytes(value))
    manifest = {
        "schema": "snapshot-2.1",
        "name": "agenticsec-secret-detection",
        "files": {p.name: sha(p) for p in sorted(staging.iterdir())},
        "lineage": metadata["lineage"],
    }
    (staging / "manifest.json").write_bytes(json_bytes(manifest))
    digest = sha(staging / "manifest.json")
    destination = root / digest
    if destination.exists():
        import shutil

        shutil.rmtree(staging)
        verify_snapshot(destination, digest)
    else:
        staging.rename(destination)
        for path in destination.iterdir():
            path.chmod(0o400)
        destination.chmod(0o500)
    return destination, digest


def verify_snapshot(path: Path, expected: str) -> SnapshotManifest:
    if (
        path.is_symlink()
        or (path / "manifest.json").is_symlink()
        or sha(path / "manifest.json") != expected
    ):
        raise ValueError("snapshot_digest_mismatch")
    manifest = SnapshotManifest.model_validate(json.loads((path / "manifest.json").read_text()))
    if set(manifest.files) != {
        "records.jsonl.gz",
        "files.jsonl.gz",
        "split.json",
        "metadata.json",
        "labels.json",
    }:
        raise ValueError("snapshot_schema")
    if {p.name for p in path.iterdir()} != set(manifest.files) | {"manifest.json"}:
        raise ValueError("snapshot_extra_files")
    for name, checksum in manifest.files.items():
        entry = path / name
        if entry.is_symlink() or sha(entry) != checksum:
            raise ValueError("snapshot_component_mismatch")
    return manifest


def read_snapshot(path: Path, expected: str) -> tuple[list[CanonicalSample], dict[str, str]]:
    verify_snapshot(path, expected)
    metadata: SnapshotMetadata = json.loads((path / "metadata.json").read_text())
    if metadata.get("sources") and {s["source"] for s in metadata["sources"]} != {"creddata"}:
        raise ValueError("creddata_only_required")
    records = [
        CanonicalSample.model_validate_json(line)
        for line in gzip.decompress((path / "records.jsonl.gz").read_bytes()).splitlines()
    ]
    if any(r.source != "creddata" for r in records):
        raise ValueError("creddata_only_required")
    files = {
        row["path"]: row["content"]
        for row in (
            json.loads(line)
            for line in gzip.decompress((path / "files.jsonl.gz").read_bytes()).splitlines()
        )
    }
    return records, files


def fetch_snapshot(uri: str, expected: str, cache: Path, tracking_uri: str) -> Path:
    from mlflow import MlflowClient

    match = re.fullmatch(r"runs:/([a-f0-9]{32})/snapshot-([a-f0-9]{64})", uri)
    if not match or match.group(2) != expected:
        raise ValueError("invalid_snapshot_uri")
    client = MlflowClient(tracking_uri=validate_tracking_uri(tracking_uri))
    artifact_uri = client.get_run(match.group(1)).info.artifact_uri
    if artifact_uri is None or not artifact_uri.startswith("mlflow-artifacts:/"):
        raise ValueError("snapshot_requires_proxy")
    cache.mkdir(parents=True, exist_ok=True, mode=0o700)
    destination = cache / expected
    if destination.exists():
        verify_snapshot(destination, expected)
        return destination
    with tempfile.TemporaryDirectory(dir=cache, prefix="download-") as temporary:
        directory = Path(temporary)
        result = Path(client.download_artifacts(match.group(1), "snapshot-" + expected, temporary))
        if result.is_symlink() or not result.resolve().is_relative_to(directory.resolve()):
            raise ValueError("snapshot_download_path")
        verify_snapshot(result, expected)
        result.rename(destination)
    return destination


def assign_dataset_version(digest: str) -> str:
    import mlflow

    versions = {
        run.data.tags["snapshot_sha256"]: run.data.tags["dataset_version"]
        for run in mlflow.search_runs(
            filter_string="tags.run_kind = 'dataset'", output_format="list"
        )
        if {"snapshot_sha256", "dataset_version"} <= run.data.tags.keys()
    }
    return versions.get(digest, f"v{len(set(versions.values())) + 1}")


def dataset_version(snapshot_uri: str, tracking_uri: str | None = None) -> str:
    import mlflow

    match = re.fullmatch(r"runs:/([a-f0-9]{32})/snapshot-[a-f0-9]{64}", snapshot_uri)
    if match is None:
        raise ValueError("invalid_snapshot_uri")
    client = mlflow.MlflowClient(tracking_uri)
    version = client.get_run(match.group(1)).data.tags.get("dataset_version")
    if version is None:
        raise ValueError("dataset_version_missing")
    return version


def log_inputs(
    records: list[CanonicalSample], snapshot_uri: str, digest: str
) -> dict[str, PandasDataset]:
    import mlflow
    import pandas as pd
    from mlflow.data.pandas_dataset import from_pandas

    from secret_scanner.infrastructure.data.mlflow_source import SnapshotSource

    version = dataset_version(snapshot_uri)
    datasets: dict[str, PandasDataset] = {}
    for split, context in [
        ("train", "training"),
        ("validation", "validation"),
        ("test", "testing"),
    ]:
        rows = [{"sample_id": r.sample_id, "split": r.split} for r in records if r.split == split]
        data = from_pandas(
            pd.DataFrame(rows),
            source=SnapshotSource(snapshot_uri, digest, mlflow.get_tracking_uri()),
            name=f"creddata-{version}-{split}",
            digest=digest[:12],
        )
        mlflow.log_input(
            data,
            context=context,
            tags={
                "snapshot_sha256": digest,
                "dataset_version": version,
                "lineage": "explicit metadata.json",
            },
        )
        datasets[split] = data
    return datasets


def experiment_snapshot(root: Path, tracking_uri: str) -> tuple[DatasetReference, Path]:
    reference: DatasetReference = json.loads((root / "dataset-reference.json").read_text())
    directory = fetch_snapshot(
        reference["snapshot_uri"], reference["digest"], root / "snapshot-cache", tracking_uri
    )
    return reference, directory
