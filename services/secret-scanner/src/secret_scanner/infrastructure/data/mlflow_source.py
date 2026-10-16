"""MLflow reference with a verified custom loader, not an automatic lineage claim."""

from pathlib import Path
from tempfile import mkdtemp
from typing import Any

from mlflow.data.dataset_source import DatasetSource
from mlflow.data.dataset_source_registry import register_dataset_source

from secret_scanner.infrastructure.data.snapshot import fetch_snapshot


class SnapshotSource(DatasetSource):
    def __init__(self, uri: str, digest: str, tracking_uri: str) -> None:
        self.uri = uri
        self.digest = digest
        self.tracking_uri = tracking_uri

    @staticmethod
    def _get_source_type() -> str:
        return "agenticsec_snapshot_v2"

    def load(self) -> str:
        return str(
            fetch_snapshot(
                self.uri,
                self.digest,
                Path(mkdtemp(prefix="secret-scanner-snapshot-")),
                self.tracking_uri,
            )
        )

    @staticmethod
    def _can_resolve(raw_source: object) -> bool:
        return isinstance(raw_source, dict) and raw_source.get("type") == "agenticsec_snapshot_v2"

    @classmethod
    def _resolve(cls, raw_source: object) -> "SnapshotSource":
        if not isinstance(raw_source, dict):
            raise TypeError("invalid_snapshot_reference")
        return cls.from_dict(raw_source)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self._get_source_type(),
            "uri": self.uri,
            "digest": self.digest,
            "tracking_uri": self.tracking_uri,
        }

    @classmethod
    def from_dict(cls, source_dict: dict[str, Any]) -> "SnapshotSource":
        return cls(source_dict["uri"], source_dict["digest"], source_dict["tracking_uri"])


register_dataset_source(SnapshotSource)  # type: ignore[arg-type]  # upstream expects a class
