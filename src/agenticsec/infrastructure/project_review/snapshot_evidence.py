from agenticsec.project_inputs.local_reader import LocalSnapshotReader
from agenticsec.project_inputs.store import SnapshotIntegrityError, SnapshotNotFoundError
from project_review.application.errors import EvidenceIntegrityError
from project_review.models import ExcerptRef, ScanRef, SourceExcerpt

_MAX_FILE_BYTES = 256 * 1024
_MAX_EXCERPT_LINES = 20
_MAX_EXCERPT_BYTES = 2 * 1024


class SnapshotEvidenceReader:
    def __init__(self, snapshots: LocalSnapshotReader) -> None:
        self._snapshots = snapshots

    async def read_excerpt(self, scan: ScanRef, ref: ExcerptRef) -> SourceExcerpt | None:
        line_count = ref.end_line - ref.start_line + 1
        if ref.start_line < 1 or not 1 <= line_count <= _MAX_EXCERPT_LINES:
            return None

        try:
            content = await self._read_source(scan, ref.path)
        except SnapshotNotFoundError:
            return None
        except SnapshotIntegrityError:
            # Raise outside the handler so the storage exception stays out of the chain.
            pass
        else:
            return _excerpt(content, ref) if content is not None else None
        raise EvidenceIntegrityError()

    async def _read_source(self, scan: ScanRef, path: str) -> bytes | None:
        snapshot = await self._snapshots.open(scan.project_id, scan.snapshot_id)
        source = next((item for item in snapshot.manifest.files if item.path == path), None)
        if source is None or source.blob.size > _MAX_FILE_BYTES:
            return None
        return await snapshot.read_blob(source.blob)


def _excerpt(content: bytes, ref: ExcerptRef) -> SourceExcerpt | None:
    if b"\x00" in content:
        return None
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return None

    lines = text.replace("\r\n", "\n").split("\n")
    if lines[-1] == "":
        lines.pop()
    if ref.end_line > len(lines):
        return None
    excerpt = "\n".join(lines[ref.start_line - 1 : ref.end_line])
    if len(excerpt.encode("utf-8")) > _MAX_EXCERPT_BYTES:
        return None
    return SourceExcerpt(ref=ref, text=excerpt)
