from asyncio import CancelledError
from io import BytesIO
from pathlib import Path
from traceback import format_exception
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from project_review.application.errors import EvidenceIntegrityError
from project_review.application.ports import EvidenceReader, SourceContextReader
from project_review.models import ExcerptRef, FileLocation, FindingRef, ScanRef, SourceExcerpt

from agenticsec.infrastructure.project_review.snapshot_evidence import SnapshotEvidenceReader
from agenticsec.project_inputs.local_reader import (
    LocalSnapshotReader,
    LocalVerifiedSnapshot,
    project_snapshot_store,
)
from agenticsec.project_inputs.store import SnapshotStore

_PATH = "src/config.py"
_FINDING = FindingRef(execution_id=UUID(int=2), result_id=UUID(int=3), finding_id=UUID(int=4))


def _scan(snapshot_id: str, project_id: str = "demo") -> ScanRef:
    return ScanRef(
        project_id=project_id,
        run_id=UUID(int=1),
        snapshot_id=snapshot_id,
        profile_id="project-analysis",
        profile_version=1,
    )


def _ref(start: int, end: int, path: str = _PATH) -> ExcerptRef:
    return ExcerptRef(
        finding_ref=_FINDING,
        path=path,
        start_line=start,
        end_line=end,
    )


@pytest.fixture
def store(tmp_path: Path) -> SnapshotStore:
    return project_snapshot_store(tmp_path, "demo")


@pytest.fixture
def reader(tmp_path: Path) -> SnapshotEvidenceReader:
    return SnapshotEvidenceReader(LocalSnapshotReader(tmp_path, {"demo"}))


@pytest.mark.parametrize("separator", ["\n", "\r\n"])
@pytest.mark.parametrize("trailing_newline", [False, True])
async def test_returns_exact_inclusive_range_with_original_ref(
    store: SnapshotStore, reader: EvidenceReader, separator: str, trailing_newline: bool
) -> None:
    source = separator.join(("before", "привет", "東京"))
    if trailing_newline:
        source += separator
    scan = _scan(store.build("demo", [(_PATH, BytesIO(source.encode()))]))
    ref = _ref(2, 3)

    excerpt = await reader.read_excerpt(scan, ref)

    assert excerpt is not None
    assert excerpt.ref is ref
    assert excerpt.text == "привет\n東京"
    assert "привет" not in repr(excerpt)


async def test_denies_foreign_project_and_snapshot_and_missing_snapshot(
    tmp_path: Path,
    store: SnapshotStore,
    reader: SnapshotEvidenceReader,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    files = [(_PATH, BytesIO(b"foreign source"))]
    foreign_id = project_snapshot_store(tmp_path, "other").build("other", files)
    assert await reader.read_excerpt(_scan(foreign_id, "other"), _ref(1, 1)) is None
    assert await reader.read_excerpt(_scan(foreign_id), _ref(1, 1)) is None
    assert await reader.read_excerpt(_scan("0" * 64), _ref(1, 1)) is None

    # Even inside the authorized directory, the manifest must belong to that project.
    assert store.build("other", [(_PATH, BytesIO(b"foreign source"))]) == foreign_id
    assert await reader.read_excerpt(_scan(foreign_id), _ref(1, 1)) is None

    read_blob = AsyncMock(side_effect=AssertionError("unexpected blob read"))
    monkeypatch.setattr(LocalVerifiedSnapshot, "read_blob", read_blob)
    location = FileLocation(path=_PATH, start_line=1)
    for scan in (_scan(foreign_id, "other"), _scan(foreign_id), _scan("0" * 64)):
        assert await reader.read_context(scan, _FINDING, location) == "source_file_unavailable"
    read_blob.assert_not_awaited()


@pytest.mark.parametrize("path", ["config.py", "src/Config.py", "src/config.py.bak", "sbom.json"])
async def test_reads_only_the_exact_source_path_from_the_requested_manifest(
    store: SnapshotStore,
    reader: SnapshotEvidenceReader,
    monkeypatch: pytest.MonkeyPatch,
    path: str,
) -> None:
    store.build("demo", [(path, BytesIO(b"source in a different snapshot"))])
    scan = _scan(
        store.build(
            "demo",
            [(_PATH, BytesIO(b"source in this snapshot"))],
            sboms=[("application/spdx+json", BytesIO(b"{}"))],
        )
    )
    (store.root / "sbom.json").write_bytes(b"not in the manifest")
    read_blob = AsyncMock(side_effect=AssertionError("unexpected blob read"))
    monkeypatch.setattr(LocalVerifiedSnapshot, "read_blob", read_blob)

    assert await reader.read_excerpt(scan, _ref(1, 1, path)) is None
    location = FileLocation(path=path, start_line=1)
    assert await reader.read_context(scan, _FINDING, location) == "source_file_unavailable"
    read_blob.assert_not_awaited()


@pytest.mark.parametrize("version", [1, 2])
@pytest.mark.parametrize("damage", [b"edited", b"extra length", None])
async def test_blob_integrity_failure_has_no_storage_traceback(
    store: SnapshotStore, reader: SnapshotEvidenceReader, damage: bytes | None, version: int
) -> None:
    scan = _scan(store.build("demo", [(_PATH, BytesIO(b"source"))]))
    blob = store.blobs / store.load(scan.snapshot_id).files[0].blob.sha256
    if damage is None:
        blob.unlink()
    else:
        blob.write_bytes(damage)

    with pytest.raises(EvidenceIntegrityError, match=r"^review_evidence_integrity_error$") as error:
        if version == 1:
            await reader.read_excerpt(scan, _ref(1, 1))
        else:
            await reader.read_context(scan, _FINDING, FileLocation(path=_PATH, start_line=1))

    assert error.value.__context__ is None
    rendered = "".join(format_exception(error.value))
    assert str(store.root) not in rendered
    assert "store.py" not in rendered
    assert "local_reader.py" not in rendered
    assert damage is None or damage.decode() not in rendered


@pytest.mark.parametrize("version", [1, 2])
async def test_corrupt_manifest_is_an_integrity_failure(
    store: SnapshotStore, reader: SnapshotEvidenceReader, version: int
) -> None:
    scan = _scan(store.build("demo", [(_PATH, BytesIO(b"source"))]))
    (store.manifests / scan.snapshot_id).write_bytes(b"damaged")

    with pytest.raises(EvidenceIntegrityError, match=r"^review_evidence_integrity_error$") as error:
        if version == 1:
            await reader.read_excerpt(scan, _ref(1, 1))
        else:
            await reader.read_context(scan, _FINDING, FileLocation(path=_PATH, start_line=1))

    assert error.value.__context__ is None
    rendered = "".join(format_exception(error.value))
    assert str(store.root) not in rendered
    assert "store.py" not in rendered
    assert "local_reader.py" not in rendered


@pytest.mark.parametrize(
    ("size", "start", "end"),
    [(256 * 1024 + 1, 1, 1), (64, 1, 21), (64, 0, 1), (64, 2, 1)],
)
async def test_checks_file_size_and_line_range_before_reading_blob(
    store: SnapshotStore,
    reader: EvidenceReader,
    monkeypatch: pytest.MonkeyPatch,
    size: int,
    start: int,
    end: int,
) -> None:
    scan = _scan(store.build("demo", [(_PATH, BytesIO(b"x" * size))]))
    ref = _ref(1, 1).model_copy(update={"start_line": start, "end_line": end})
    read_blob = AsyncMock(side_effect=AssertionError("unexpected blob read"))
    monkeypatch.setattr(LocalVerifiedSnapshot, "read_blob", read_blob)

    assert await reader.read_excerpt(scan, ref) is None
    read_blob.assert_not_awaited()


async def test_accepts_exact_file_and_line_limits(
    store: SnapshotStore, reader: EvidenceReader
) -> None:
    prefix = b"line\n" * 20
    source = prefix + b"x" * (256 * 1024 - len(prefix))
    scan = _scan(store.build("demo", [(_PATH, BytesIO(source))]))

    excerpt = await reader.read_excerpt(scan, _ref(1, 20))

    assert excerpt is not None
    assert excerpt.text == "\n".join(["line"] * 20)


@pytest.mark.parametrize(
    ("source", "end"),
    [(b"", 1), (b"line", 2), (b"line\n", 2), (b"line\r\n", 2), ("line\u2028next".encode(), 2)],
)
async def test_rejects_range_past_end_of_file(
    store: SnapshotStore, reader: EvidenceReader, source: bytes, end: int
) -> None:
    scan = _scan(store.build("demo", [(_PATH, BytesIO(source))]))

    assert await reader.read_excerpt(scan, _ref(1, end)) is None


async def test_counts_empty_line_before_final_newline(
    store: SnapshotStore, reader: EvidenceReader
) -> None:
    scan = _scan(store.build("demo", [(_PATH, BytesIO(b"first\r\n\r\n"))]))

    excerpt = await reader.read_excerpt(scan, _ref(2, 2))

    assert excerpt is not None
    assert excerpt.text == ""
    assert await reader.read_excerpt(scan, _ref(3, 3)) is None


@pytest.mark.parametrize("source", [b"valid\n\x00", b"valid\n\xff"])
async def test_rejects_nul_and_invalid_utf8_even_outside_excerpt(
    store: SnapshotStore, reader: SnapshotEvidenceReader, source: bytes
) -> None:
    scan = _scan(store.build("demo", [(_PATH, BytesIO(source))]))

    assert await reader.read_excerpt(scan, _ref(1, 1)) is None
    location = FileLocation(path=_PATH, start_line=1)
    assert await reader.read_context(scan, _FINDING, location) == "source_not_text"


async def test_excerpt_byte_limit_includes_multibyte_text_and_line_separator(
    store: SnapshotStore, reader: EvidenceReader
) -> None:
    text = "я" * 1023 + "\nx"
    ref = _ref(1, 2)
    exact = _scan(store.build("demo", [(_PATH, BytesIO(text.encode()))]))
    oversized = _scan(store.build("demo", [(_PATH, BytesIO((text + "y").encode()))]))

    excerpt = await reader.read_excerpt(exact, ref)

    assert excerpt is not None
    assert excerpt.text == text
    assert await reader.read_excerpt(oversized, ref) is None


@pytest.mark.parametrize(
    ("start", "end", "first", "last"),
    [(4, None, 2, 6), (1, 1, 1, 3), (8, None, 6, 8), (4, 5, 2, 7)],
)
async def test_context_returns_two_neighbors_and_preserves_normalized_lines(
    store: SnapshotStore,
    reader: SourceContextReader,
    start: int,
    end: int | None,
    first: int,
    last: int,
) -> None:
    lines = ["header", "  привет", "", "    東京", "\tmarked", "after", "next", "last"]
    source = "\r\n".join(lines) + "\r\n"
    scan = _scan(store.build("demo", [(_PATH, BytesIO(source.encode()))]))
    location = FileLocation(path=_PATH, start_line=start, end_line=end)

    context = await reader.read_context(scan, _FINDING, location)

    assert isinstance(context, SourceExcerpt)
    assert context.ref == _ref(first, last)
    assert context.ref.finding_ref is _FINDING
    assert context.text == "\n".join(lines[first - 1 : last])


@pytest.mark.parametrize(("end", "first", "last"), [(19, 1, 20), (20, 2, 21), (22, 3, 22)])
async def test_context_line_limit_trims_farthest_neighbor_below_on_tie(
    store: SnapshotStore, reader: SourceContextReader, end: int, first: int, last: int
) -> None:
    lines = [f"line {number}" for number in range(1, 25)]
    scan = _scan(store.build("demo", [(_PATH, BytesIO("\n".join(lines).encode()))]))

    context = await reader.read_context(
        scan, _FINDING, FileLocation(path=_PATH, start_line=3, end_line=end)
    )

    assert isinstance(context, SourceExcerpt)
    assert context.ref == _ref(first, last)
    assert context.text == "\n".join(lines[first - 1 : last])


async def test_context_byte_limit_counts_utf8_and_lf_at_exact_boundary(
    store: SnapshotStore, reader: SourceContextReader
) -> None:
    lines = ["Ж", "aa", "я" * 1020, "b", "Б"]
    scan = _scan(store.build("demo", [(_PATH, BytesIO("\r\n".join(lines).encode()))]))
    location = FileLocation(path=_PATH, start_line=3)

    context = await reader.read_context(scan, _FINDING, location)

    assert isinstance(context, SourceExcerpt)
    assert context.ref == _ref(1, 4)
    assert context.text == "\n".join(lines[:-1])
    assert len(context.text.encode()) == 2048


@pytest.mark.parametrize(
    ("source", "end"),
    [(b"line\n" * 21, 21), (("я" * 1023 + "\nxy").encode(), 2)],
)
async def test_context_rejects_marked_range_that_cannot_fit(
    store: SnapshotStore, reader: SourceContextReader, source: bytes, end: int
) -> None:
    scan = _scan(store.build("demo", [(_PATH, BytesIO(source))]))
    location = FileLocation(path=_PATH, start_line=1, end_line=end)

    assert await reader.read_context(scan, _FINDING, location) == "source_context_too_large"


async def test_context_checks_missing_and_invalid_coordinates_before_opening_snapshot(
    reader: SourceContextReader, monkeypatch: pytest.MonkeyPatch
) -> None:
    open_snapshot = AsyncMock(side_effect=AssertionError("unexpected snapshot open"))
    monkeypatch.setattr(LocalSnapshotReader, "open", open_snapshot)
    scan = _scan("0" * 64)
    location = FileLocation(path=_PATH, end_line=2)
    assert await reader.read_context(scan, _FINDING, location) == "source_coordinates_missing"
    for changes in ({"start_line": 0}, {"start_line": 3}):
        invalid = location.model_copy(update=changes)
        assert await reader.read_context(scan, _FINDING, invalid) == "source_range_out_of_bounds"
    open_snapshot.assert_not_awaited()


@pytest.mark.parametrize(
    ("source", "start", "end", "reason"),
    [
        (b"", 1, None, "source_range_out_of_bounds"),
        (b"line\r\n", 2, None, "source_range_out_of_bounds"),
        (b"one\ntwo", 1, 3, "source_range_out_of_bounds"),
        ("before\n \t\u2003\n\nafter".encode(), 2, 3, "source_context_empty"),
    ],
)
async def test_context_checks_marked_range_instead_of_neighboring_text(
    store: SnapshotStore,
    reader: SourceContextReader,
    source: bytes,
    start: int,
    end: int | None,
    reason: str,
) -> None:
    scan = _scan(store.build("demo", [(_PATH, BytesIO(source))]))
    location = FileLocation(path=_PATH, start_line=start, end_line=end)
    assert await reader.read_context(scan, _FINDING, location) == reason


async def test_context_rejects_oversized_file_before_reading_blob(
    store: SnapshotStore, reader: SourceContextReader, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan = _scan(store.build("demo", [(_PATH, BytesIO(b"x" * (256 * 1024 + 1)))]))
    location = FileLocation(path=_PATH, start_line=1)
    read_blob = AsyncMock(side_effect=AssertionError("unexpected blob read"))
    monkeypatch.setattr(LocalVerifiedSnapshot, "read_blob", read_blob)

    assert await reader.read_context(scan, _FINDING, location) == "source_file_too_large"
    read_blob.assert_not_awaited()


async def test_context_propagates_cancelled_read(
    store: SnapshotStore, reader: SourceContextReader, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan = _scan(store.build("demo", [(_PATH, BytesIO(b"line"))]))
    location = FileLocation(path=_PATH, start_line=1)
    monkeypatch.setattr(LocalVerifiedSnapshot, "read_blob", AsyncMock(side_effect=CancelledError))

    with pytest.raises(CancelledError):
        await reader.read_context(scan, _FINDING, location)
