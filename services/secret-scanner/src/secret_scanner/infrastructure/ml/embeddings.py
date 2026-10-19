import json
import re
from pathlib import Path
from typing import Literal, TypedDict

from secret_scanner.domain.dataset import CanonicalSample
from secret_scanner.infrastructure.data.snapshot import (
    DatasetReference,
    dataset_version,
    log_inputs,
    sha,
)

SPLITS = ("train", "validation")


class EmbeddingsReference(TypedDict):
    variant: Literal["E0", "E1"]
    run_id: str
    embeddings_uri: str
    sha256: dict[str, str]


def reference_path(root: Path, variant: Literal["E0", "E1"]) -> Path:
    return root / f"{variant}-embeddings.json"


def log_embeddings(
    root: Path,
    variant: Literal["E0", "E1"],
    dataset: DatasetReference,
    records: list[CanonicalSample],
) -> EmbeddingsReference:
    import mlflow
    import numpy as np

    paths = {split: root / f"{variant}-{split}.npz" for split in SPLITS}
    digests = {split: sha(path) for split, path in paths.items()}
    existing = reference_path(root, variant)
    if existing.exists():
        reference: EmbeddingsReference = json.loads(existing.read_text())
        if reference["sha256"] == digests:
            return reference
    with np.load(paths["train"], allow_pickle=False) as values:
        encoder = {key: str(values[key]) for key in ("model", "revision", "policy", "device")}
    version = dataset_version(dataset["snapshot_uri"])
    with mlflow.start_run(run_name=f"data-embeddings-{variant}-{version}") as run:
        mlflow.set_tags(
            {
                "run_kind": "embeddings",
                "variant": variant,
                "stage": "03",
                "dataset_version": version,
                "snapshot_sha256": dataset["digest"],
            }
        )
        log_inputs(records, dataset["snapshot_uri"], dataset["digest"])
        mlflow.log_params(
            {
                "encoder": encoder["model"],
                "encoder_revision": encoder["revision"],
                "policy": encoder["policy"],
                "device": encoder["device"],
                **{f"{split}_sha256": digest for split, digest in digests.items()},
            }
        )
        for path in paths.values():
            mlflow.log_artifact(str(path), "embeddings")
        reference = {
            "variant": variant,
            "run_id": run.info.run_id,
            "embeddings_uri": f"runs:/{run.info.run_id}/embeddings",
            "sha256": digests,
        }
    existing.write_text(json.dumps(reference, indent=2))
    return reference


def fetch_embeddings(
    root: Path, variant: Literal["E0", "E1"], tracking_uri: str
) -> tuple[EmbeddingsReference, dict[str, Path]]:
    from mlflow.artifacts import download_artifacts

    reference: EmbeddingsReference = json.loads(reference_path(root, variant).read_text())
    if reference["variant"] != variant or set(reference["sha256"]) != set(SPLITS):
        raise ValueError("embeddings_reference_mismatch")
    if re.fullmatch(r"runs:/[a-f0-9]{32}/embeddings", reference["embeddings_uri"]) is None:
        raise ValueError("invalid_embeddings_uri")
    cache = root / "embeddings-cache" / reference["run_id"]
    paths = {}
    for split, digest in reference["sha256"].items():
        path = cache / f"{variant}-{split}.npz"
        if not path.exists():
            download_artifacts(
                artifact_uri=f"{reference['embeddings_uri']}/{path.name}",
                dst_path=str(cache),
                tracking_uri=tracking_uri,
            )
        if path.is_symlink() or sha(path) != digest:
            raise ValueError("embeddings_digest_mismatch")
        paths[split] = path
    return reference, paths
