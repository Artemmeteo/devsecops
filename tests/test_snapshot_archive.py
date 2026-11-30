import gzip
import tarfile
from hashlib import sha256
from io import BytesIO

import pytest

from agenticsec.project_inputs.archive import open_tar_gz
from agenticsec.project_inputs.limits import SnapshotUploadLimits
from agenticsec.project_inputs.store import SnapshotStore
from agenticsec.project_inputs.upload_errors import SnapshotUploadError

BLOCK = 512


def record(name, content=b"", kind=tarfile.REGTYPE):
    member = tarfile.TarInfo(name)
    member.type = kind
    member.size = len(content)
    return member.tobuf(format=tarfile.USTAR_FORMAT) + content + bytes(-len(content) % BLOCK)


def packed(*records):
    return gzip.compress(b"".join(records) + bytes(2 * BLOCK))


def upload(directory, compressed, *, digest=None, limits=None):
    return open_tar_gz(
        BytesIO(compressed),
        expected_sha256=digest or sha256(compressed).hexdigest(),
        limits=limits or SnapshotUploadLimits(),
        staging_dir=directory,
    )


def assert_rejected(directory, compressed, code="invalid_archive", **options):
    with pytest.raises(SnapshotUploadError) as caught, upload(directory, compressed, **options):
        pytest.fail("invalid input reached the consumer")
    assert caught.value.code == str(caught.value) == code
    assert not list(directory.iterdir())


def test_git_pax_archive_registers_regular_files_including_a_long_path(tmp_path):
    raw = BytesIO()
    long_path = "src/" + "a" * 150 + ".py"
    with tarfile.open(
        fileobj=raw, mode="w:gz", format=tarfile.PAX_FORMAT, pax_headers={"comment": "a" * 40}
    ) as writer:
        writer.addfile(tarfile.TarInfo("empty.txt"))
        directory = tarfile.TarInfo("src/")
        directory.type = tarfile.DIRTYPE
        writer.addfile(directory)
        file = tarfile.TarInfo(long_path)
        content = bytes(range(256)) * 1024
        file.size = len(content)
        writer.addfile(file, BytesIO(content))

    staging = tmp_path / "staging"
    staging.mkdir()
    store = SnapshotStore(tmp_path / "store")
    with upload(staging, raw.getvalue()) as files:
        registration = store.register("project", files)
    manifest = store.verify(registration.snapshot_id)
    assert [(f.path, store.read_blob(f.blob)) for f in manifest.files] == [
        ("empty.txt", b""),
        (long_path, content),
    ]
    assert not list(staging.iterdir())


def test_nonseekable_short_reads_and_independent_member_streams(tmp_path):
    class Source(BytesIO):
        def seek(self, *args):
            pytest.fail("upload source must be consumed sequentially")

        def read(self, size=-1):
            assert 0 < size <= 65536
            return super().read(min(size, 7))

    compressed = packed(record("first", b"A" * 12345), record("second", b"B" * 12345))
    with open_tar_gz(
        Source(compressed),
        expected_sha256=sha256(compressed).hexdigest(),
        limits=SnapshotUploadLimits(),
        staging_dir=tmp_path,
    ) as files:
        (_, first), (_, second) = files
        assert first.read(10) == b"A" * 10
        assert second.read() == b"B" * 12345
        assert first.read() == b"A" * 12335
    assert first.closed and second.closed


def test_hash_is_checked_before_gzip_decoding(tmp_path):
    assert_rejected(tmp_path, b"not gzip", "archive_sha256_mismatch", digest="0" * 64)


@pytest.mark.parametrize("damage", ["crc", "trailer", "extra_member", "header"])
def test_gzip_integrity_is_checked_through_eof(tmp_path, damage):
    data = packed(record("valid", b"data"))
    if damage == "crc":
        data = data[:-8] + bytes([data[-8] ^ 1]) + data[-7:]
    elif damage == "trailer":
        data = data[:-1]
    elif damage == "header":
        data = data[:3] + bytes([data[3] | 0x80]) + data[4:]
    else:
        data += gzip.compress(b"")[:-1]
    assert_rejected(tmp_path, data)


def test_valid_gzip_members_can_split_a_tar_entry(tmp_path):
    tar = record("valid", b"abc") + bytes(2 * BLOCK)
    compressed = gzip.compress(tar[:513]) + gzip.compress(tar[513:])
    with upload(tmp_path, compressed) as files:
        assert [(path, stream.read()) for path, stream in files] == [("valid", b"abc")]


@pytest.mark.parametrize(
    "suffix",
    [
        b"",
        bytes(BLOCK),
        bytes(2 * BLOCK - 1),
        bytes(2 * BLOCK) + b"!",
        bytes(2 * BLOCK) + record("hidden"),
        b"!" + record("bad-checksum")[1:] + bytes(2 * BLOCK),
        record("truncated", bytes(2 * BLOCK))[:BLOCK],
        record("bad-padding", b"x")[:-1] + b"!" + bytes(2 * BLOCK),
    ],
)
def test_invalid_tar_after_valid_entry_is_rejected_before_iteration(tmp_path, suffix):
    assert_rejected(tmp_path, gzip.compress(record("valid", b"data") + suffix))


@pytest.mark.parametrize(
    "kind",
    [
        tarfile.SYMTYPE,
        tarfile.LNKTYPE,
        tarfile.FIFOTYPE,
        tarfile.CHRTYPE,
        tarfile.BLKTYPE,
        tarfile.GNUTYPE_SPARSE,
        tarfile.GNUTYPE_LONGNAME,
        tarfile.CONTTYPE,
        b"?",
    ],
)
def test_unsupported_entry_types(tmp_path, kind):
    assert_rejected(tmp_path, packed(record("entry", kind=kind)))


@pytest.mark.parametrize("name", ["/absolute", "../parent", "a/../b", "./entry", "a//b", "a\\b"])
def test_invalid_final_path(tmp_path, name):
    assert_rejected(tmp_path, packed(record(name)))


@pytest.mark.parametrize(
    "records",
    [
        (record("a"), record("a")),
        (record("a", kind=tarfile.DIRTYPE), record("a", kind=tarfile.DIRTYPE)),
        (record("a", kind=tarfile.DIRTYPE), record("a")),
        (record("a"), record("a-b"), record("a/b/c")),
        (record("a/b"), record("a")),
        (record("a"), record("pax", b"9 path=a\n", tarfile.XHDTYPE), record("b")),
    ],
)
def test_duplicate_and_conflicting_paths(tmp_path, records):
    assert_rejected(tmp_path, packed(*records))


@pytest.mark.parametrize(
    "body,kind",
    [
        (b"15 path=../bad\n", tarfile.XHDTYPE),
        (b"22 GNU.sparse.size=24\n", tarfile.XHDTYPE),
        (b"9 path=a\n", tarfile.XGLTYPE),
        (b"9 path=a\n9 path=b\n", tarfile.XHDTYPE),
        (b"80 path=incomplete\n", tarfile.XHDTYPE),
        (b"9 path=x!", tarfile.XHDTYPE),
        (b"9 path=\xff\n", tarfile.XHDTYPE),
        (b"11 mtime=x\n", tarfile.XHDTYPE),
    ],
)
def test_pax_has_bounded_framing_and_only_supported_keys(tmp_path, body, kind):
    assert_rejected(tmp_path, packed(record("pax", body, kind), record("safe")))


def test_dangling_pax_is_not_an_empty_snapshot(tmp_path):
    assert_rejected(tmp_path, packed(record("pax", b"9 path=a\n", tarfile.XHDTYPE)))


def test_oversized_pax_is_rejected_from_its_header(tmp_path):
    info = tarfile.TarInfo("pax")
    info.type = tarfile.XHDTYPE
    info.size = 1024**3
    assert_rejected(tmp_path, packed(info.tobuf()), "upload_limit_exceeded")


@pytest.mark.parametrize(
    "field",
    [
        "max_archive_bytes",
        "max_tar_bytes",
        "max_file_bytes",
        "max_snapshot_bytes",
        "max_files",
        "max_tar_entries",
    ],
)
def test_each_archive_budget_accepts_boundary_and_rejects_one_less(tmp_path, field):
    data = packed(
        record("global", b"13 comment=a\n", tarfile.XGLTYPE),
        record("dir", kind=tarfile.DIRTYPE),
        record("pax", b"9 path=a\n", tarfile.XHDTYPE),
        record("placeholder", b"abc"),
        record("b", b"abc"),
    )
    tar_size = len(gzip.decompress(data))
    bounds = dict(
        max_archive_bytes=len(data),
        max_tar_bytes=tar_size,
        max_file_bytes=3,
        max_snapshot_bytes=6,
        max_sbom_bytes=1,
        max_files=2,
        max_sboms=1,
        max_tar_entries=5,
    )
    with upload(tmp_path, data, limits=SnapshotUploadLimits(**bounds)) as files:
        assert [(name, stream.read()) for name, stream in files] == [("a", b"abc"), ("b", b"abc")]
    bounds[field] -= 1
    assert_rejected(tmp_path, data, "upload_limit_exceeded", limits=SnapshotUploadLimits(**bounds))
