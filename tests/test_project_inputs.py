import json
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from io import BytesIO
from pathlib import Path

import pytest
from pydantic import ValidationError
from secret_scanner.domain.models import MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES, ScanRequest
from secret_scanner.infrastructure.clients.http import request_payload
from secret_scanner.presentation.http.dto import parse_process_request

from agenticsec.project_inputs import store as storage
from agenticsec.project_inputs.models import BlobRef, OciImageRef, SbomRef
from agenticsec.project_inputs.secret_scan import SecretScanInputError, to_scan_request
from agenticsec.project_inputs.store import SnapshotError, SnapshotIntegrityError, SnapshotStore


@pytest.fixture
def store(tmp_path):
    return SnapshotStore(tmp_path)


def test_content_address_covers_bytes_revision_project_and_artifacts(store):
    raw = bytes(range(256))
    inputs = [("nested/b.bin", raw), ("a.txt", b"abc")]
    sboms = [
        ("application/spdx+json", b'{"spdxVersion":"SPDX-2.3"}'),
        ("application/vnd.cyclonedx+json", b'{"bomFormat":"CycloneDX"}'),
    ]
    image = OciImageRef(reference="registry.example:5000/group/image@sha256:" + "1" * 64)

    def build(files=inputs, artifacts=sboms, project="demo", revision="r1", ref=image):
        return store.build(
            project,
            ((p, BytesIO(b)) for p, b in files),
            revision=revision,
            sboms=((m, BytesIO(b)) for m, b in artifacts),
            image=ref,
        )

    snapshot = build()
    assert snapshot == build(reversed(inputs), reversed(sboms))
    manifest = store.verify(snapshot)
    assert manifest.snapshot_id == snapshot == sha256(manifest.canonical_bytes()).hexdigest()
    assert [item.path for item in manifest.files] == ["a.txt", "nested/b.bin"]
    blob = manifest.files[1].blob
    assert blob.size == len(raw) and blob.sha256 == sha256(raw).hexdigest()
    assert store.read_blob(blob) == raw
    assert [(a.media_type, store.read_blob(a.blob)) for a in manifest.sboms] == sboms
    assert manifest.image == image
    variants = {
        snapshot,
        build([inputs[0], ("a.txt", b"abd")]),
        build(project="other"),
        build(revision="r2"),
        build(ref=None),
        build(artifacts=[]),
    }
    assert len(variants) == 6


@pytest.mark.parametrize(
    "path", ["", "/abs", "a//b", "a/../b", "./x", "a/", "x\\y", "C:/x", "a\x00b"]
)
def test_invalid_paths_abort_before_publication(store, path):
    with pytest.raises(SnapshotError):
        store.build("project", [("valid", BytesIO(b"valid")), (path, BytesIO(b"content"))])
    assert not list(store.manifests.iterdir())
    assert not list(store.blobs.iterdir())


def test_duplicates_and_interrupted_stream_leave_previous_snapshot_intact(store):
    class FailingStream(BytesIO):
        def read(self, size=-1):
            raise RuntimeError("synthetic-private")

    good = store.build("p", [("a", BytesIO(b"unchanged"))])
    for files in [
        [("b", BytesIO(b"one")), ("b", BytesIO(b"two"))],
        [("b", BytesIO(b"one")), ("c", FailingStream())],
    ]:
        with pytest.raises(SnapshotError) as caught:
            store.build("p", files)
        assert "synthetic-private" not in str(caught.value)
    assert [p.name for p in store.manifests.iterdir()] == [good]
    assert store.read_blob(store.load(good).files[0].blob) == b"unchanged"


def test_streaming_limits_include_sboms_and_repeated_content(store, monkeypatch):
    class BoundedStream(BytesIO):
        def read(self, size=-1):
            assert 0 < size <= 64 * 1024
            return super().read(min(size, 2))

    monkeypatch.setattr(storage, "MAX_BLOB_BYTES", 4)
    monkeypatch.setattr(storage, "MAX_SNAPSHOT_BYTES", 8)
    store.build("p", [("a", BoundedStream(b"1234")), ("b", BoundedStream(b"1234"))])
    assert len(list(store.blobs.iterdir())) == 1
    with pytest.raises(SnapshotError, match="too_large"):
        store.build("p", [("a", BoundedStream(b"12345"))])
    with pytest.raises(SnapshotError, match="too_large"):
        store.build(
            "p",
            [("a", BoundedStream(b"1234")), ("b", BoundedStream(b"1234"))],
            sboms=[("application/spdx+json", BoundedStream(b"x"))],
        )
    monkeypatch.setattr(storage, "MAX_FILES", 1)
    with pytest.raises(SnapshotError, match="too_many_files"):
        store.build("p", [("a", BytesIO()), ("b", BytesIO())])
    with pytest.raises(SnapshotError, match="too_many_files"):
        store.build("p", [("a", BytesIO())], sboms=[("application/spdx+json", BytesIO())])


@pytest.mark.parametrize("value", [b"changed", b"private-longer", b"", None])
def test_adapter_rejects_missing_or_tampered_blob_before_returning_content(store, value):
    snapshot = store.build("p", [("a", BytesIO(b"private"))])
    blob = store.load(snapshot).files[0].blob
    path = store.blobs / blob.sha256
    if value is None:
        path.unlink()
    else:
        path.write_bytes(value)
    with pytest.raises(SnapshotIntegrityError) as caught:
        to_scan_request(store, snapshot, ["a"])
    assert "private" not in str(caught.value)


def test_loading_manifest_checks_identifier_content_and_canonical_representation(store):
    snapshot = store.build("p", [])
    path = store.manifests / snapshot
    original = path.read_bytes()
    path.write_bytes(original + b" ")
    for identifier in [snapshot, "../escape", "0" * 64]:
        with pytest.raises(SnapshotIntegrityError):
            store.load(identifier)
    for content in [original + b" ", original.replace(b'"version":1', b'"version":2')]:
        identifier = sha256(content).hexdigest()
        (store.manifests / identifier).write_bytes(content)
        with pytest.raises(SnapshotIntegrityError):
            store.load(identifier)


def test_snapshot_verification_detects_corruption_in_a_separate_sbom(store):
    snapshot = store.build(
        "p", [("a", BytesIO(b"text"))], sboms=[("application/spdx+json", BytesIO(b"{}"))]
    )
    sbom = store.load(snapshot).sboms[0].blob
    (store.blobs / sbom.sha256).write_bytes(b"[]")
    with pytest.raises(SnapshotIntegrityError, match="blob_integrity_mismatch"):
        store.verify(snapshot)


@pytest.mark.parametrize("invalid", ["duplicate", "count", "total"])
def test_hash_matching_manifest_must_still_obey_inventory_limits(store, invalid):
    ref = {"sha256": "1" * 64, "size": storage.MAX_BLOB_BYTES}
    count = {"duplicate": 2, "count": storage.MAX_FILES + 1, "total": 9}[invalid]
    files = [{"path": "a" if invalid == "duplicate" else str(i), "blob": ref} for i in range(count)]
    manifest = {
        "version": 1,
        "project_id": "p",
        "revision": None,
        "files": files,
        "sboms": [],
        "image": None,
    }
    files.sort(key=lambda item: item["path"])
    content = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    digest = sha256(content).hexdigest()
    (store.manifests / digest).write_bytes(content)
    with pytest.raises(SnapshotIntegrityError, match="invalid_manifest"):
        store.load(digest)


def test_oversized_manifest_cannot_be_published_or_loaded(store, monkeypatch):
    digest = store.build("p", [])
    monkeypatch.setattr(storage, "_MAX_MANIFEST_BYTES", 16)
    with pytest.raises(SnapshotError, match="manifest_too_large"):
        store.build("other", [])
    assert [path.name for path in store.manifests.iterdir()] == [digest]
    with pytest.raises(SnapshotIntegrityError, match="manifest_too_large"):
        store.load(digest)


@pytest.mark.parametrize(
    "repository",
    ["https://registry/image", "repo:latest", "../repo", "user@registry/image", "[a:::0]/image"],
)
def test_image_requires_a_repository_pinned_by_digest(repository):
    with pytest.raises(ValidationError):
        OciImageRef(reference=repository + "@sha256:" + "a" * 64)
    with pytest.raises(ValidationError):
        OciImageRef(reference="repo@sha256:short")
    with pytest.raises(ValidationError):
        SbomRef(media_type="text/plain", blob=BlobRef(size=0, sha256="0" * 64))


def test_concurrent_publication_can_be_read_immediately(store):
    def publish(index):
        content = str(index % 3).encode()
        identifier = store.build("p", [("shared", BytesIO(b"shared")), ("a", BytesIO(content))])
        assert store.read_blob(store.load(identifier).files[0].blob) == content
        return identifier

    with ThreadPoolExecutor(6) as pool:
        assert len(set(pool.map(publish, range(18)))) == 3
    assert len(list(store.blobs.iterdir())) == 4


def test_interrupted_blob_publication_does_not_expose_a_partial_manifest(store, monkeypatch):
    existing = store.build("p", [("existing", BytesIO(b"saved"))])
    replace = Path.replace
    broken_blob = store.blobs / sha256(b"second").hexdigest()

    def fail_one_blob(path, target):
        if target == broken_blob:
            raise OSError("synthetic write failure")
        return replace(path, target)

    def publish():
        return store.build("p", [("a", BytesIO(b"first")), ("b", BytesIO(b"second"))])

    with monkeypatch.context() as patch:
        patch.setattr(Path, "replace", fail_one_blob)
        with pytest.raises(OSError):
            publish()
    assert [path.name for path in store.manifests.iterdir()] == [existing]
    assert store.verify(existing).snapshot_id == existing
    retry = publish()
    assert store.verify(retry).snapshot_id == retry


def test_selected_text_passes_existing_scanner_wire_contract(store):
    source = "Привет\r\n".encode()
    identifier = store.build(
        "project",
        [("a.txt", BytesIO(source)), ("empty", BytesIO()), ("bin", BytesIO(b"\xff"))],
        revision="r1",
    )
    request = to_scan_request(store, identifier, ["empty", "a.txt"])
    assert isinstance(request, ScanRequest)
    decoded = parse_process_request(json.dumps(request_payload(request)).encode())
    assert decoded == request and decoded.revision == "r1" and decoded.request_id == identifier
    assert [(f.path, f.content.get_secret_value().encode()) for f in decoded.files] == [
        ("empty", b""),
        ("a.txt", source),
    ]


@pytest.mark.parametrize(
    "paths,reason",
    [
        ([], "selection"),
        (["missing"], "missing"),
        (["good", "../bad"], "relative_path"),
        (["good", "bad"], "invalid_utf8"),
        (["nul"], "nul_in_source"),
        (["good", "good"], "duplicate"),
        (["good"] * (MAX_FILES + 1), "selection"),
    ],
)
def test_entire_selection_fails_with_typed_error(store, paths, reason):
    identifier = store.build(
        "p",
        [("good", BytesIO()), ("bad", BytesIO(b"private\xff")), ("nul", BytesIO(b"private\x00"))],
    )
    with pytest.raises(SecretScanInputError, match=reason) as caught:
        to_scan_request(store, identifier, paths)
    assert "private" not in str(caught.value)


def test_scanner_byte_limits_apply_to_selection_before_reading(store):
    full = b"x" * MAX_FILE_BYTES
    names = [str(i) for i in range(MAX_TOTAL_BYTES // MAX_FILE_BYTES)]
    identifier = store.build(
        "p",
        [(name, BytesIO(full)) for name in names]
        + [("extra", BytesIO(b"x")), ("oversize", BytesIO(full + b"x"))],
    )
    assert len(to_scan_request(store, identifier, names).files) == len(names)
    for paths in [[*names, "extra"], ["oversize"]]:
        with pytest.raises(SecretScanInputError, match="scan_size_limit"):
            to_scan_request(store, identifier, paths)
    long_revision = store.build("p", [("a", BytesIO())], revision="r" * 129)
    with pytest.raises(SecretScanInputError):
        to_scan_request(store, long_revision, ["a"])
