from collections.abc import Sequence

from pydantic import SecretStr, ValidationError
from secret_scanner.domain.models import (
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_TOTAL_BYTES,
    ScanRequest,
    SourceFile,
    is_binary,
)

from .models import BlobRef, relative_path
from .store import SnapshotError, SnapshotStore


class SecretScanInputError(SnapshotError):
    """The requested selection cannot be represented by the Secret Scanner contract."""


def source_file(path: str, content: bytes) -> SourceFile:
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        raise SecretScanInputError("invalid_utf8") from None
    if is_binary(text):
        raise SecretScanInputError("nul_in_source")
    return SourceFile(path=path, content=SecretStr(text))


def to_scan_request(store: SnapshotStore, snapshot_id: str, paths: Sequence[str]) -> ScanRequest:
    if isinstance(paths, str) or not 1 <= len(paths) <= MAX_FILES:
        raise SecretScanInputError("invalid_file_selection")
    manifest = store.load(snapshot_id)
    available = {file.path: file.blob for file in manifest.files}
    selected: dict[str, BlobRef] = {}
    total = 0
    for path in paths:
        try:
            relative_path(path)
        except ValueError:
            raise SecretScanInputError("invalid_relative_path") from None
        if path in selected or path not in available:
            raise SecretScanInputError("duplicate_or_missing_path")
        blob = available[path]
        total += blob.size
        if blob.size > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES:
            raise SecretScanInputError("scan_size_limit")
        selected[path] = blob

    files = [source_file(path, store.read_blob(blob)) for path, blob in selected.items()]
    try:
        return ScanRequest(request_id=snapshot_id, revision=manifest.revision, files=tuple(files))
    except ValidationError:
        raise SecretScanInputError("invalid_scan_request") from None
