from io import BytesIO
from pathlib import Path
from traceback import format_exception
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from project_review.application.errors import EvidenceIntegrityError
from project_review.application.ports import EvidenceReader
from project_review.models import ExcerptRef, FindingRef, ScanRef

from agenticsec.infrastructure.project_review.snapshot_evidence import SnapshotEvidenceReader
from agenticsec.project_inputs.local_reader import (
    LocalSnapshotReader,
    LocalVerifiedSnapshot,
    project_snapshot_store,
)
from agenticsec.project_inputs.store import SnapshotStore

_PATH = "src/config.py"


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
        finding_ref=FindingRef(
            execution_id=UUID(int=2), result_id=UUID(int=3), finding_id=UUID(int=4)
        ),
        path=path,
        start_line=start,
        end_line=end,
    )


@pytest.fixture
def store(tmp_path: Path) -> SnapshotStore:
    return project_snapshot_store(tmp_path, "demo")


@pytest.fixture
def reader(tmp_path: Path) -> EvidenceReader:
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
    tmp_path: Path, store: SnapshotStore, reader: EvidenceReader
) -> None:
    files = [(_PATH, BytesIO(b"foreign source"))]
    foreign_id = project_snapshot_store(tmp_path, "other").build("other", files)
    assert await reader.read_excerpt(_scan(foreign_id, "other"), _ref(1, 1)) is None
    assert await reader.read_excerpt(_scan(foreign_id), _ref(1, 1)) is None
    assert await reader.read_excerpt(_scan("0" * 64), _ref(1, 1)) is None

    # Even inside the authorized directory, the manifest must belong to that project.
    assert store.build("other", [(_PATH, BytesIO(b"foreign source"))]) == foreign_id
    assert await reader.read_excerpt(_scan(foreign_id), _ref(1, 1)) is None


@pytest.mark.parametrize("path", ["config.py", "src/Config.py", "src/config.py.bak", "sbom.json"])
async def test_reads_only_the_exact_source_path_from_the_requested_manifest(
    store: SnapshotStore, reader: EvidenceReader, monkeypatch: pytest.MonkeyPatch, path: str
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
    read_blob.assert_not_awaited()


@pytest.mark.parametrize("damage", [b"edited", b"extra length", None])
async def test_blob_integrity_failure_has_no_storage_traceback(
    store: SnapshotStore, reader: EvidenceReader, damage: bytes | None
) -> None:
    scan = _scan(store.build("demo", [(_PATH, BytesIO(b"source"))]))
    blob = store.blobs / store.load(scan.snapshot_id).files[0].blob.sha256
    if damage is None:
        blob.unlink()
    else:
        blob.write_bytes(damage)

    with pytest.raises(EvidenceIntegrityError, match=r"^review_evidence_integrity_error$") as error:
        await reader.read_excerpt(scan, _ref(1, 1))

    assert error.value.__context__ is None
    rendered = "".join(format_exception(error.value))
    assert str(store.root) not in rendered
    assert "store.py" not in rendered
    assert "local_reader.py" not in rendered


async def test_corrupt_manifest_is_an_integrity_failure(
    store: SnapshotStore, reader: EvidenceReader
) -> None:
    scan = _scan(store.build("demo", [(_PATH, BytesIO(b"source"))]))
    (store.manifests / scan.snapshot_id).write_bytes(b"damaged")

    with pytest.raises(EvidenceIntegrityError, match=r"^review_evidence_integrity_error$") as error:
        await reader.read_excerpt(scan, _ref(1, 1))

    assert error.value.__context__ is None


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
    store: SnapshotStore, reader: EvidenceReader, source: bytes
) -> None:
    scan = _scan(store.build("demo", [(_PATH, BytesIO(source))]))

    assert await reader.read_excerpt(scan, _ref(1, 1)) is None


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
