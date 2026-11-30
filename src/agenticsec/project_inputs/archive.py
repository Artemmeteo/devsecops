import io
import os
import re
import tarfile
import zlib
from collections.abc import Buffer, Iterator
from contextlib import closing, contextmanager
from hashlib import sha256
from itertools import pairwise
from pathlib import Path
from tempfile import TemporaryFile
from typing import BinaryIO
from weakref import WeakSet

from .limits import SnapshotUploadLimits
from .models import Digest, relative_path
from .upload_errors import SnapshotUploadError

_CHUNK = 64 * 1024
_BLOCK = tarfile.BLOCKSIZE
_ZERO_BLOCK = bytes(_BLOCK)
_MAX_PAX_BYTES = 16 * 1024


def _stage_compressed(source: BinaryIO, target: BinaryIO, expected: Digest, limit: int) -> None:
    digest = sha256()
    size = 0
    while chunk := source.read(min(_CHUNK, limit - size + 1)):
        size += len(chunk)
        if size > limit:
            raise SnapshotUploadError("upload_limit_exceeded")
        digest.update(chunk)
        target.write(chunk)
    if digest.hexdigest() != expected:
        raise SnapshotUploadError("archive_sha256_mismatch")
    target.seek(0)


def _decompress(source: BinaryIO, target: BinaryIO, limit: int) -> int:
    size = 0
    decoder = zlib.decompressobj(wbits=31)  # gzip framing, including header and trailer checks
    while compressed := source.read(_CHUNK):
        while compressed:
            if decoder.eof:
                compressed = compressed.lstrip(b"\0")
                if not compressed:
                    break
                decoder = zlib.decompressobj(wbits=31)
            try:
                chunk = decoder.decompress(compressed, min(_CHUNK, limit - size + 1))
            except zlib.error:
                raise SnapshotUploadError("invalid_archive") from None
            size += len(chunk)
            if size > limit:
                raise SnapshotUploadError("upload_limit_exceeded")
            target.write(chunk)
            compressed = decoder.unused_data if decoder.eof else decoder.unconsumed_tail
    if not decoder.eof:
        raise SnapshotUploadError("invalid_archive")
    target.seek(0)
    return size


def _pax_path(data: bytes, header_type: bytes) -> str | None:
    allowed = {b"comment", b"mtime"} if header_type == tarfile.XGLTYPE else {b"path", b"mtime"}
    path = None
    offset = 0
    if not data:
        raise SnapshotUploadError("invalid_archive")
    while offset < len(data):
        space = data.find(b" ", offset, offset + 6)
        digits = data[offset:space]
        if space < 0 or not digits.isdigit() or digits.startswith(b"0"):
            raise SnapshotUploadError("invalid_archive")
        end = offset + int(digits)
        if not space + 1 < end <= len(data) or data[end - 1 : end] != b"\n":
            raise SnapshotUploadError("invalid_archive")
        key, separator, value = data[space + 1 : end - 1].partition(b"=")
        if not separator or key not in allowed:
            raise SnapshotUploadError("invalid_archive")
        allowed.remove(key)
        try:
            text = value.decode("utf-8")
        except UnicodeDecodeError:
            raise SnapshotUploadError("invalid_archive") from None
        if "\0" in text or (key == b"mtime" and not re.fullmatch(rb"-?[0-9]+(?:\.[0-9]+)?", value)):
            raise SnapshotUploadError("invalid_archive")
        if key == b"path":
            path = text
        offset = end
    return path


def _index_tar(
    stream: BinaryIO,
    length: int,
    limits: SnapshotUploadLimits,
    *,
    file_count: int,
    payload: int,
) -> list[tarfile.TarInfo]:
    entries: dict[str, tarfile.TarInfo] = {}
    count = 0
    pending_pax = False
    pax_path = None
    if length % _BLOCK:
        raise SnapshotUploadError("invalid_archive")
    while (block := stream.read(_BLOCK)) != _ZERO_BLOCK:
        if len(block) != _BLOCK:
            raise SnapshotUploadError("invalid_archive")
        count += 1
        if count > limits.max_tar_entries:
            raise SnapshotUploadError("upload_limit_exceeded")
        try:
            member = tarfile.TarInfo.frombuf(block, "utf-8", "surrogateescape")
        except tarfile.HeaderError:
            raise SnapshotUploadError("invalid_archive") from None
        size = member.size
        if size < 0:
            raise SnapshotUploadError("invalid_archive")
        member.offset_data = stream.tell()
        padding = -size % _BLOCK
        if member.type in (tarfile.XGLTYPE, tarfile.XHDTYPE):
            if size > _MAX_PAX_BYTES:
                raise SnapshotUploadError("upload_limit_exceeded")
            if pending_pax or (member.type == tarfile.XGLTYPE and count != 1):
                raise SnapshotUploadError("invalid_archive")
            pax_path = _pax_path(stream.read(size), member.type)
            pending_pax = member.type == tarfile.XHDTYPE
        else:
            if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE):
                raise SnapshotUploadError("invalid_archive")
            name = member.name if pax_path is None else pax_path
            if member.isdir():
                if size:
                    raise SnapshotUploadError("invalid_archive")
                name = name.removesuffix("/")
            else:
                payload += size
                file_count += 1
                if (
                    size > limits.max_file_bytes
                    or payload > limits.max_snapshot_bytes
                    or file_count > limits.max_files
                ):
                    raise SnapshotUploadError("upload_limit_exceeded")
            try:
                member.name = relative_path(name)
            except ValueError:
                raise SnapshotUploadError("invalid_archive") from None
            if member.name in entries:
                raise SnapshotUploadError("invalid_archive")
            entries[member.name] = member
            pending_pax = False
            pax_path = None
            stream.seek(size, os.SEEK_CUR)
        if stream.tell() > length or stream.read(padding) != bytes(padding):
            raise SnapshotUploadError("invalid_archive")

    if pending_pax or stream.read(_BLOCK) != _ZERO_BLOCK:
        raise SnapshotUploadError("invalid_archive")
    while tail := stream.read(_CHUNK):
        if tail.strip(b"\0"):
            raise SnapshotUploadError("invalid_archive")

    # Sorting with a trailing slash places every parent immediately before its descendants.
    ordered = sorted(entries, key=lambda name: name + "/")
    for parent, following in pairwise(ordered):
        if not entries[parent].isdir() and following.startswith(parent + "/"):
            raise SnapshotUploadError("invalid_archive")
    return [entry for entry in entries.values() if not entry.isdir()]


class _MemberStream(io.RawIOBase):
    """Independent read cursor over a validated extent of the staged tar."""

    def __init__(self, tar: BinaryIO, member: tarfile.TarInfo) -> None:
        self._tar = tar
        self._offset = member.offset_data
        self._remaining = member.size

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Buffer) -> int:
        view = memoryview(buffer).cast("B")
        size = min(self._remaining, len(view))
        data = os.pread(self._tar.fileno(), size, self._offset)
        if size and not data:
            raise OSError("staged tar ended unexpectedly")
        view[: len(data)] = data
        self._offset += len(data)
        self._remaining -= len(data)
        return len(data)


@contextmanager
def open_tar_gz(
    archive: BinaryIO,
    *,
    expected_sha256: Digest,
    limits: SnapshotUploadLimits,
    staging_dir: Path,
    reserved_files: int = 0,
    reserved_bytes: int = 0,
) -> Iterator[Iterator[tuple[str, BinaryIO]]]:
    """Validate the entire upload before exposing file streams scoped to this context."""
    if reserved_files < 0 or reserved_bytes < 0:
        raise ValueError("archive budget reservations must be non-negative")
    if reserved_files > limits.max_files or reserved_bytes > limits.max_snapshot_bytes:
        raise SnapshotUploadError("upload_limit_exceeded")
    with TemporaryFile(dir=staging_dir) as tar:
        with TemporaryFile(dir=staging_dir) as compressed:
            _stage_compressed(archive, compressed, expected_sha256, limits.max_archive_bytes)
            length = _decompress(compressed, tar, limits.max_tar_bytes)
        members = _index_tar(tar, length, limits, file_count=reserved_files, payload=reserved_bytes)
        streams: WeakSet[io.BufferedReader] = WeakSet()

        def files() -> Iterator[tuple[str, BinaryIO]]:
            for member in members:
                stream = io.BufferedReader(_MemberStream(tar, member))
                streams.add(stream)
                yield member.name, stream

        with closing(files()) as iterator:
            try:
                yield iterator
            finally:
                for stream in streams:
                    stream.close()
