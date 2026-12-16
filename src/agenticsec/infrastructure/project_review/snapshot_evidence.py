from agenticsec.project_inputs.local_reader import LocalSnapshotReader
from agenticsec.project_inputs.store import SnapshotIntegrityError, SnapshotNotFoundError
from project_review.application.errors import EvidenceIntegrityError
from project_review.models import (
    ExcerptRef,
    FileLocation,
    FindingRef,
    ScanRef,
    SourceContextUnavailableReason,
    SourceExcerpt,
)

_MAX_FILE_BYTES = 256 * 1024
_MAX_EXCERPT_LINES = 20
_MAX_EXCERPT_BYTES = 2 * 1024
_CONTEXT_LINES = 2


class SnapshotEvidenceReader:
    def __init__(self, snapshots: LocalSnapshotReader) -> None:
        self._snapshots = snapshots

    async def read_excerpt(self, scan: ScanRef, ref: ExcerptRef) -> SourceExcerpt | None:
        line_count = ref.end_line - ref.start_line + 1
        if ref.start_line < 1 or not 1 <= line_count <= _MAX_EXCERPT_LINES:
            return None

        lines = await self._read_source_lines(scan, ref.path)
        if isinstance(lines, str) or ref.end_line > len(lines):
            return None
        text = "\n".join(lines[ref.start_line - 1 : ref.end_line])
        if len(text.encode("utf-8")) > _MAX_EXCERPT_BYTES:
            return None
        return SourceExcerpt(ref=ref, text=text)

    async def read_context(
        self, scan: ScanRef, finding_ref: FindingRef, location: FileLocation
    ) -> SourceExcerpt | SourceContextUnavailableReason:
        start = location.start_line
        if start is None:
            return "source_coordinates_missing"
        end = location.end_line if location.end_line is not None else start
        if start < 1 or end < start:
            return "source_range_out_of_bounds"

        lines = await self._read_source_lines(scan, location.path)
        if isinstance(lines, str):
            return lines
        if end > len(lines):
            return "source_range_out_of_bounds"
        marked = "\n".join(lines[start - 1 : end])
        if not marked.strip():
            return "source_context_empty"
        if end - start + 1 > _MAX_EXCERPT_LINES or len(marked.encode("utf-8")) > _MAX_EXCERPT_BYTES:
            return "source_context_too_large"

        first = max(1, start - _CONTEXT_LINES)
        last = min(len(lines), end + _CONTEXT_LINES)
        text = "\n".join(lines[first - 1 : last])
        while (
            last - first + 1 > _MAX_EXCERPT_LINES or len(text.encode("utf-8")) > _MAX_EXCERPT_BYTES
        ):
            # Trim the farthest neighbor, choosing the one below on a tie.
            if last - end >= start - first:
                last -= 1
            else:
                first += 1
            text = "\n".join(lines[first - 1 : last])
        ref = ExcerptRef(
            finding_ref=finding_ref, path=location.path, start_line=first, end_line=last
        )
        return SourceExcerpt(ref=ref, text=text)

    async def _read_source_lines(
        self, scan: ScanRef, path: str
    ) -> list[str] | SourceContextUnavailableReason:
        try:
            snapshot = await self._snapshots.open(scan.project_id, scan.snapshot_id)
            source = next((item for item in snapshot.manifest.files if item.path == path), None)
            if source is None:
                return "source_file_unavailable"
            if source.blob.size > _MAX_FILE_BYTES:
                return "source_file_too_large"
            content = await snapshot.read_blob(source.blob)
        except SnapshotNotFoundError:
            return "source_file_unavailable"
        except SnapshotIntegrityError:
            # Raise outside the handler so the storage exception stays out of the chain.
            pass
        else:
            return _decode_lines(content)
        raise EvidenceIntegrityError()


def _decode_lines(content: bytes) -> list[str] | SourceContextUnavailableReason:
    if b"\x00" in content:
        return "source_not_text"
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return "source_not_text"

    lines = text.replace("\r\n", "\n").split("\n")
    if lines[-1] == "":
        lines.pop()
    return lines
