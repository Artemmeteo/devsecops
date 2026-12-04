"""Verify an externally published DB release. Never update databases in a worker."""

import hashlib
import os
import re
import sqlite3
import struct
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import unquote

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from supply_chain_analyzer.json_input import decode_json
from supply_chain_analyzer.local_files import open_regular_file, read_bounded_file

type Database = Literal["trivy-vuln", "trivy-java", "grype"]
type Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]

# These are the only files the offline CLI may see in its cache.
FILES: dict[Database, tuple[str, str, int]] = {
    "trivy-vuln": ("trivy/db/trivy.db", "trivy/db/metadata.json", 2),
    "trivy-java": ("trivy/java-db/trivy-java.db", "trivy/java-db/metadata.json", 1),
    "grype": ("grype/6/vulnerability.db", "grype/6/import.json", 6),
}


class DatabaseError(RuntimeError):
    """Stable public code. Never include a path, data or a SQLite diagnostic."""


class _ManifestModel(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True, extra="forbid", hide_input_in_errors=True)


class DatabaseEntry(_ManifestModel):
    name: Database
    schema_version: int
    built_at: AwareDatetime
    source: str = Field(max_length=512, repr=False)
    database_sha256: Digest
    metadata_sha256: Digest


class DatabaseManifest(_ManifestModel):
    format_version: Literal[1]
    databases: tuple[DatabaseEntry, ...] = Field(min_length=1, max_length=3)


@dataclass(frozen=True)
class DatabaseBundle:
    root: Path
    sha256: str
    manifest: DatabaseManifest

    def entry(self, name: Database) -> DatabaseEntry:
        for entry in self.manifest.databases:
            if entry.name == name:
                return entry
        raise DatabaseError("database_missing")


def sha256_file(root: Path, relative: Path) -> str:
    with open_regular_file(root, relative) as stream:
        digest = hashlib.sha256()
        while block := stream.read(1024 * 1024):
            digest.update(block)
        return digest.hexdigest()


def load_database_bundle(root: Path, expected_sha256: str) -> DatabaseBundle:
    """Pin the bytes of the publisher's manifest to a digest supplied out of band."""
    try:
        if not root.is_absolute() or root.resolve(strict=True) != root:
            raise DatabaseError("database_path_invalid")
        raw = read_bounded_file(root, Path("bundle.json"), 16 * 1024)
        if hashlib.sha256(raw).hexdigest() != expected_sha256:
            raise DatabaseError("database_checksum_invalid")
        decode_json(raw)  # Reject duplicate fields before typed JSON decoding.
        manifest = DatabaseManifest.model_validate_json(raw)
        if len({item.name for item in manifest.databases}) != len(manifest.databases):
            raise DatabaseError("database_manifest_invalid")
    except FileNotFoundError:
        raise DatabaseError("database_missing") from None
    except OSError, ValueError, RecursionError:
        raise DatabaseError("database_manifest_invalid") from None
    return DatabaseBundle(root, expected_sha256, manifest)


def check_database_age(entry: DatabaseEntry, max_age: timedelta, now: datetime) -> None:
    if now.utcoffset() is None or max_age <= timedelta(0):
        raise DatabaseError("database_age_policy_invalid")
    if not timedelta(0) <= now - entry.built_at <= max_age:
        raise DatabaseError("database_stale")


def _check_database(root: Path, entry: DatabaseEntry) -> None:
    data, metadata, schema = FILES[entry.name]
    if entry.schema_version != schema:
        raise DatabaseError("database_schema_invalid")
    if entry.name == "grype":
        source = r"https://grype\.anchore\.io/databases/v6/[\w.:-]+#sha256=[0-9a-f]{64}"
    else:
        repo = "trivy-db" if entry.name == "trivy-vuln" else "trivy-java-db"
        source = rf"ghcr\.io/aquasecurity/{repo}@sha256:[0-9a-f]{{64}}"
    if re.fullmatch(source, entry.source, re.ASCII) is None:
        raise DatabaseError("database_source_invalid")
    if (
        sha256_file(root, Path(data)) != entry.database_sha256
        or sha256_file(root, Path(metadata)) != entry.metadata_sha256
    ):
        raise DatabaseError("database_checksum_invalid")
    meta = decode_json(read_bounded_file(root, Path(metadata), 16384))
    if not isinstance(meta, dict):
        raise DatabaseError("database_metadata_invalid")
    if entry.name != "grype":
        if type(meta.get("Version")) is not int or meta["Version"] != schema:
            raise DatabaseError("database_schema_invalid")
        if datetime.fromisoformat(meta["UpdatedAt"]) != entry.built_at:
            raise DatabaseError("database_metadata_invalid")
    if entry.name == "trivy-vuln":
        with open_regular_file(root, Path(data)) as stream:
            # bbolt little-endian metadata page, magic and file format version.
            header = stream.read(64)
            if len(header) < 64 or header[16:24] != bytes.fromhex("edda0ced02000000"):
                raise DatabaseError("database_format_invalid")
            page_size = struct.unpack_from("<I", header, 24)[0]
            pages = struct.unpack_from("<Q", header, 56)[0]
            if (
                page_size not in {4096, 8192, 16384, 32768, 65536}
                or pages < 4
                or pages * page_size > os.fstat(stream.fileno()).st_size
            ):
                raise DatabaseError("database_format_invalid")
        return
    uri = (root / data).as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        if entry.name == "trivy-java":
            db.execute("SELECT id, group_id, artifact_id FROM artifacts LIMIT 0")
            db.execute("SELECT artifact_id, version, sha1, archive_type FROM indices LIMIT 0")
        else:
            origin, checksum = entry.source.split("#sha256=")
            if unquote(str(meta.get("source"))) != f"{origin}?checksum=sha256:{checksum}":
                raise DatabaseError("database_source_invalid")
            if not re.fullmatch(r"v6\.\d+\.\d+", str(meta.get("client_version")), re.ASCII):
                raise DatabaseError("database_schema_invalid")
            rows = db.execute("SELECT model, build_timestamp FROM db_metadata LIMIT 2").fetchall()
            if len(rows) != 1 or rows[0][0] != schema:
                raise DatabaseError("database_schema_invalid")
            if datetime.fromisoformat(rows[0][1]) != entry.built_at or not re.fullmatch(
                r"xxh64:[0-9a-f]{16}", str(meta.get("digest"))
            ):
                raise DatabaseError("database_metadata_invalid")


def validate_database_bundle(
    bundle: DatabaseBundle,
    required: tuple[Database, ...],
    max_age: timedelta,
    *,
    now: datetime | None = None,
) -> None:
    """Check all bytes before accepting work. The release must stay mounted read-only."""
    when = now if now is not None else datetime.now(UTC)
    for name in required:
        bundle.entry(name)
    try:
        expected = {Path("bundle.json")}
        for entry in bundle.manifest.databases:
            _check_database(bundle.root, entry)
            expected.update(Path(path) for path in FILES[entry.name][:2])
        for path in tuple(expected):
            expected.update(path.parents)
        for directory in sorted(expected):
            if (bundle.root / directory).is_dir():
                actual = {directory / child.name for child in (bundle.root / directory).iterdir()}
                if actual - expected:
                    raise DatabaseError("database_unlisted_file")
        for name in required:
            check_database_age(bundle.entry(name), max_age, when)
    except FileNotFoundError:
        raise DatabaseError("database_missing") from None
    except OSError, sqlite3.Error, ValueError, RecursionError, KeyError, TypeError:
        raise DatabaseError("database_format_invalid") from None
