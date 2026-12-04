import hashlib
import json
import sqlite3
import struct
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from supply_chain_analyzer.databases import (
    FILES,
    Database,
    DatabaseBundle,
    DatabaseEntry,
    DatabaseError,
    DatabaseManifest,
    load_database_bundle,
    sha256_file,
    validate_database_bundle,
)

_NOW = datetime(2026, 12, 3, 5, tzinfo=UTC)
_AGE = timedelta(days=2)
_ALL: tuple[Database, ...] = ("trivy-vuln", "trivy-java", "grype")


def _publish(root: Path, entries: tuple[DatabaseEntry, ...]) -> DatabaseBundle:
    raw = DatabaseManifest(format_version=1, databases=entries).model_dump_json().encode()
    (root / "bundle.json").write_bytes(raw)
    return load_database_bundle(root, hashlib.sha256(raw).hexdigest())


@pytest.fixture
def bundle(tmp_path: Path) -> DatabaseBundle:
    entries = []
    for name in _ALL:
        data, meta, schema = FILES[name]
        file = tmp_path / data
        file.parent.mkdir(parents=True)
        if name == "trivy-vuln":
            raw = bytearray(16384)
            struct.pack_into("<III", raw, 16, 0xED0CDAED, 2, 4096)
            struct.pack_into("<Q", raw, 56, 4)
            file.write_bytes(raw)
        else:
            with closing(sqlite3.connect(file)) as db:
                if name == "trivy-java":
                    db.execute("CREATE TABLE artifacts(id, group_id, artifact_id)")
                    db.execute("CREATE TABLE indices(artifact_id, version, sha1, archive_type)")
                else:
                    db.execute("CREATE TABLE db_metadata(model, build_timestamp)")
                    db.execute("INSERT INTO db_metadata VALUES (6, ?)", (_NOW.isoformat(),))
                db.commit()
        repo = "trivy-db" if name == "trivy-vuln" else "trivy-java-db"
        source = f"ghcr.io/aquasecurity/{repo}@sha256:" + "f" * 64
        metadata = {"Version": schema, "UpdatedAt": _NOW.isoformat()}
        if name == "grype":
            source = "https://grype.anchore.io/databases/v6/test.tar.zst#sha256=" + "a" * 64
            metadata = {
                "digest": "xxh64:" + "a" * 16,
                "client_version": "v6.1.10",
                "source": source.replace("#sha256=", "?checksum=sha256%3A"),
            }
        (tmp_path / meta).write_text(json.dumps(metadata))
        entries.append(
            DatabaseEntry(
                name=name,
                schema_version=schema,
                source=source,
                built_at=_NOW,
                database_sha256=sha256_file(tmp_path, Path(data)),
                metadata_sha256=sha256_file(tmp_path, Path(meta)),
            )
        )
    return _publish(tmp_path, tuple(entries))


def test_native_formats_and_exact_age_boundary(bundle: DatabaseBundle) -> None:
    validate_database_bundle(bundle, _ALL, _AGE, now=_NOW + _AGE)
    with pytest.raises(DatabaseError, match="database_stale"):
        validate_database_bundle(bundle, _ALL, _AGE, now=_NOW + _AGE + timedelta(seconds=1))
    with pytest.raises(DatabaseError, match="database_stale"):
        validate_database_bundle(bundle, _ALL, _AGE, now=_NOW - timedelta(seconds=1))


def test_release_hash_and_inventory(bundle: DatabaseBundle) -> None:
    with pytest.raises(DatabaseError, match="database_checksum_invalid"):
        load_database_bundle(bundle.root, "0" * 64)
    (bundle.root / "trivy/db/unlisted").touch()
    with pytest.raises(DatabaseError, match="database_unlisted_file"):
        validate_database_bundle(bundle, _ALL, _AGE, now=_NOW)


@pytest.mark.parametrize("name", _ALL)
def test_missing_changed_and_rehashed_invalid_files(bundle: DatabaseBundle, name: Database) -> None:
    data = Path(FILES[name][0])
    path = bundle.root / data
    path.unlink()
    with pytest.raises(DatabaseError, match="database_missing"):
        validate_database_bundle(bundle, _ALL, _AGE, now=_NOW)
    path.write_bytes(b"private-do-not-report")
    with pytest.raises(DatabaseError, match="database_checksum_invalid"):
        validate_database_bundle(bundle, _ALL, _AGE, now=_NOW)
    entry = bundle.entry(name).model_copy(
        update={"database_sha256": sha256_file(bundle.root, data)}
    )
    changed = _publish(
        bundle.root,
        tuple(entry if item.name == name else item for item in bundle.manifest.databases),
    )
    with pytest.raises(DatabaseError, match=r"^database_format_invalid$"):
        validate_database_bundle(changed, _ALL, _AGE, now=_NOW)


def test_native_schema_and_timestamp_must_match_manifest(bundle: DatabaseBundle) -> None:
    data = bundle.root / "trivy/java-db/metadata.json"
    for version, stamp, code in [(2, _NOW, "schema"), (1, _NOW - _AGE, "metadata")]:
        data.write_text(json.dumps({"Version": version, "UpdatedAt": stamp.isoformat()}))
        entry = bundle.entry("trivy-java").model_copy(
            update={"metadata_sha256": sha256_file(bundle.root, data.relative_to(bundle.root))}
        )
        changed = _publish(
            bundle.root,
            tuple(entry if item.name == entry.name else item for item in bundle.manifest.databases),
        )
        with pytest.raises(DatabaseError, match=f"^database_{code}_invalid$"):
            validate_database_bundle(changed, _ALL, _AGE, now=_NOW)


def test_image_requires_java_db_even_for_empty_image(bundle: DatabaseBundle) -> None:
    reduced = _publish(bundle.root, (bundle.entry("trivy-vuln"),))
    with pytest.raises(DatabaseError, match="database_missing"):
        validate_database_bundle(reduced, ("trivy-vuln", "trivy-java"), _AGE, now=_NOW)
