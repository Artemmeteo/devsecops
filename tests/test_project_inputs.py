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
from agenticsec.project_inputs.models import (
    BlobRef,
    Manifest,
    OciImageRef,
    OciImageSubject,
    OciPlatform,
    RevisionSubject,
    SbomBinding,
    SbomRef,
    SnapshotOrigin,
)
from agenticsec.project_inputs.secret_scan import SecretScanInputError, to_scan_request
from agenticsec.project_inputs.store import (
    SnapshotError,
    SnapshotIntegrityError,
    SnapshotNotFoundError,
    SnapshotStore,
)


@pytest.fixture
def store(tmp_path):
    return SnapshotStore(tmp_path)


def test_v1_canonical_bytes_and_snapshot_id_are_stable(store):
    content = (
        b'{"files":[],"image":null,"project_id":"demo","revision":"r1","sboms":[],"version":1}'
    )
    identifier = "7eb31e5b259b89fee31078f7cc33fc1592599d2acc04b1b70cd28e51f1e3f9a5"
    store.manifests.mkdir()
    (store.manifests / identifier).write_bytes(content)
    manifest = store.verify(identifier)
    assert manifest.canonical_bytes() == content
    assert manifest.snapshot_id == identifier
    assert store.build("demo", [], revision="r1") == identifier


@pytest.fixture
def bound_manifest():
    image = OciImageRef(reference="demo@sha256:" + "b" * 64)
    revision = "a" * 40
    sbom = SbomRef(
        media_type="application/spdx+json", blob=BlobRef(sha256=sha256(b"{}").hexdigest(), size=2)
    )
    bindings = tuple(
        SbomBinding(media_type=sbom.media_type, blob_sha256=sbom.blob.sha256, subject=subject)
        for subject in (RevisionSubject(revision=revision), OciImageSubject(image=image))
    )
    return Manifest(
        version=2,
        project_id="demo",
        revision=revision,
        files=(),
        sboms=(sbom,),
        image=image,
        origin=SnapshotOrigin(
            repository_id="repo",
            image_platform=OciPlatform(os="linux", architecture="amd64"),
            sbom_bindings=bindings,
        ),
    )


def test_v2_identity_covers_platform_and_binding_subjects(bound_manifest):
    data = bound_manifest.model_dump()
    origin = data["origin"]
    bindings = origin["sbom_bindings"]

    def with_origin(**changes):
        return Manifest.model_validate(data | {"origin": origin | changes})

    assert with_origin(sbom_bindings=bindings[::-1]).snapshot_id == bound_manifest.snapshot_id
    assert Manifest.model_validate_json(bound_manifest.canonical_bytes()) == bound_manifest
    assert (
        with_origin(image_platform=OciPlatform(os="linux", architecture="arm64")).snapshot_id
        != bound_manifest.snapshot_id
    )
    assert (
        with_origin(sbom_bindings=bindings[:1]).snapshot_id
        != with_origin(sbom_bindings=bindings[1:]).snapshot_id
    )


@pytest.mark.parametrize(
    ("changes", "error"),
    [
        ({"revision": "short"}, "pattern"),
        ({"revision": None}, "string"),
        ({"version": 1}, "origin_requires_manifest_v2"),
        ({"origin": None}, "snapshot_origin_required"),
        ({"sboms": ()}, "sbom_binding_inventory_mismatch"),
        ({"revision": "d" * 64}, "sbom_subject_mismatch"),
        ({"image": None}, "sbom_subject_mismatch"),
    ],
)
def test_manifest_rejects_invalid_provenance(bound_manifest, changes, error):
    with pytest.raises(ValidationError, match=error):
        Manifest.model_validate(bound_manifest.model_dump() | changes)


def test_v2_rejects_missing_platform_missing_bindings_and_duplicate_bindings(bound_manifest):
    data = bound_manifest.model_dump()
    origin = data["origin"]
    for changes, error in [
        ({"image_platform": None}, "image_platform_required"),
        ({"sbom_bindings": ()}, "sbom_binding_inventory_mismatch"),
        ({"sbom_bindings": origin["sbom_bindings"] * 2}, "duplicate_sbom_binding"),
    ]:
        with pytest.raises(ValidationError, match=error):
            Manifest.model_validate(data | {"origin": origin | changes})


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
    store.manifests.mkdir()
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
        registration = store.register(
            "p", [("shared", BytesIO(b"shared")), ("a", BytesIO(content))]
        )
        manifest = store.verify(registration.snapshot_id)
        assert store.read_blob(manifest.files[0].blob) == content
        return registration

    with ThreadPoolExecutor(6) as pool:
        registrations = list(pool.map(publish, range(18)))
    identifiers = {result.snapshot_id for result in registrations}
    assert len(identifiers) == 3
    assert sorted(result.snapshot_id for result in registrations if result.created) == sorted(
        identifiers
    )
    assert len(list(store.blobs.iterdir())) == 4


def test_reader_can_verify_registered_v1_and_v2_without_creating_directories(
    tmp_path, bound_manifest, monkeypatch
):
    root = tmp_path / "nested" / "store"
    writer = SnapshotStore(root)
    assert not root.exists()
    with pytest.raises(SnapshotNotFoundError):
        writer.load("0" * 64)
    assert not root.exists()
    v1 = writer.register("demo", [])
    v2 = writer.register(
        "demo",
        [],
        revision=bound_manifest.revision,
        image=bound_manifest.image,
        origin=bound_manifest.origin,
        sboms=[(bound_manifest.sboms[0].media_type, BytesIO(b"{}"))],
    )
    assert v1.created and v2.created
    assert v2.snapshot_id == bound_manifest.snapshot_id

    def read_only(*args, **kwargs):
        raise PermissionError("read-only volume")

    monkeypatch.setattr(Path, "mkdir", read_only)
    reader = SnapshotStore(root)
    assert reader.verify(v1.snapshot_id).version == 1
    assert reader.verify(v2.snapshot_id) == bound_manifest


def test_existing_corrupt_manifest_is_reported_and_preserved(store):
    result = store.register("p", [])
    path = store.manifests / result.snapshot_id
    path.write_bytes(b"corrupt")
    for operation in (lambda: store.load(result.snapshot_id), lambda: store.register("p", [])):
        with pytest.raises(SnapshotIntegrityError, match="manifest_digest_mismatch") as caught:
            operation()
        assert not isinstance(caught.value, SnapshotNotFoundError)
    assert path.read_bytes() == b"corrupt"
    path.unlink()
    with pytest.raises(SnapshotNotFoundError, match="snapshot_not_found"):
        store.load(result.snapshot_id)


@pytest.mark.parametrize("failure", ["blobs", "manifest", "manifests"])
def test_registration_propagates_sync_failure_and_can_be_retried(store, monkeypatch, failure):
    sync = storage._fsync_path

    def fail_sync(path):
        if path.name == failure:
            raise OSError("synthetic sync failure")
        sync(path)

    def register():
        return store.register("p", [("a", BytesIO(b"file"))])

    with monkeypatch.context() as patch:
        patch.setattr(storage, "_fsync_path", fail_sync)
        with pytest.raises(OSError, match="sync failure"):
            register()
    # Only the manifests directory is synced after the atomic link is visible.
    published = failure == "manifests"
    assert bool(list(store.manifests.iterdir())) == published
    retry = register()
    assert retry.created == (not published)
    assert store.verify(retry.snapshot_id).snapshot_id == retry.snapshot_id


def test_partial_manifest_write_is_invisible_to_readers(store, monkeypatch):
    manifest = Manifest(project_id="p", files=())

    def interrupted_write(path, content):
        with path.open("wb") as stream:
            stream.write(content[:5])
            stream.flush()
            with pytest.raises(SnapshotNotFoundError):
                store.load(manifest.snapshot_id)
        raise OSError("interrupted write")

    with monkeypatch.context() as patch:
        patch.setattr(Path, "write_bytes", interrupted_write)
        with pytest.raises(OSError, match="interrupted write"):
            store.register("p", [])
    assert not list(store.manifests.iterdir())
    retry = store.register("p", [])
    assert retry.created and retry.snapshot_id == manifest.snapshot_id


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
