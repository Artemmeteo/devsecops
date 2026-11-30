import gzip
import json
import tarfile
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from pathlib import Path

import pytest

from agenticsec.project_inputs.ingest import IncomingSbom, SnapshotIngestService, SnapshotUpload
from agenticsec.project_inputs.limits import SnapshotUploadLimits
from agenticsec.project_inputs.local_reader import LocalSnapshotReader, project_snapshot_store
from agenticsec.project_inputs.models import (
    OciImageRef,
    OciImageSubject,
    OciPlatform,
    RevisionSubject,
    SbomBinding,
    SbomMediaType,
    SnapshotOrigin,
)
from agenticsec.project_inputs.upload_errors import SnapshotUploadError

PROJECT = "demo"
REVISION = "a" * 40
SPDX = "application/spdx+json"
CYCLONEDX = "application/vnd.cyclonedx+json"
SPDX_DOC = {
    "spdxVersion": "SPDX-2.3",
    "SPDXID": "SPDXRef-DOCUMENT",
    "dataLicense": "CC0-1.0",
    "name": "demo",
    "documentNamespace": "https://example.invalid/spdx/demo",
}
CDX_DOC = {"bomFormat": "CycloneDX", "specVersion": "1.7"}


def make_upload(
    files: tuple[tuple[str, bytes], ...] = (("src.py", b"synthetic\n"),),
    *,
    mtime: int = 0,
    sboms: tuple[IncomingSbom, ...] = (),
) -> SnapshotUpload:
    tar = BytesIO()
    with tarfile.open(fileobj=tar, mode="w", format=tarfile.USTAR_FORMAT) as writer:
        for path, data in files:
            member = tarfile.TarInfo(path)
            member.size = len(data)
            member.mtime = mtime
            writer.addfile(member, BytesIO(data))
    archive = gzip.compress(tar.getvalue(), mtime=mtime)
    return SnapshotUpload(
        project_id=PROJECT,
        revision=REVISION,
        archive=BytesIO(archive),
        archive_sha256=sha256(archive).hexdigest(),
        origin=SnapshotOrigin(
            repository_id="repo",
            sbom_bindings=tuple(
                SbomBinding(
                    media_type=media_type,
                    blob_sha256=digest,
                    subject=RevisionSubject(revision=REVISION),
                )
                for media_type, digest in dict.fromkeys((s.media_type, s.sha256) for s in sboms)
            ),
        ),
        sboms=sboms,
    )


def incoming(media_type: SbomMediaType, content: bytes) -> IncomingSbom:
    return IncomingSbom(media_type, sha256(content).hexdigest(), BytesIO(content))


async def test_repacked_source_has_same_snapshot_and_is_readable(tmp_path: Path) -> None:
    service = SnapshotIngestService(tmp_path, SnapshotUploadLimits())
    files = (("z.txt", b"z"), ("a.txt", b"a"))
    first = make_upload(files)
    second = make_upload(files[::-1], mtime=900)
    assert first.archive_sha256 != second.archive_sha256

    registration = service.ingest(first)
    duplicate = service.ingest(second)
    assert registration.created and not duplicate.created
    assert duplicate.snapshot_id == registration.snapshot_id
    assert not first.archive.closed and not second.archive.closed

    snapshot = await LocalSnapshotReader(tmp_path, {PROJECT}).open(
        PROJECT, registration.snapshot_id
    )
    assert snapshot.manifest.version == 2
    assert snapshot.manifest.origin == first.origin
    assert not snapshot.manifest.sboms
    assert [
        (file.path, await snapshot.read_blob(file.blob)) for file in snapshot.manifest.files
    ] == [("a.txt", b"a"), ("z.txt", b"z")]


@pytest.mark.parametrize("version", ["1.4", "1.5", "1.6", "1.7"])
async def test_original_spdx_and_cyclonedx_bytes_are_preserved(
    tmp_path: Path, version: str
) -> None:
    spdx = json.dumps(SPDX_DOC, indent=2).encode() + b"\n"
    cdx_fields = CDX_DOC | {"specVersion": version, "version": 1}
    cdx = json.dumps(cdx_fields).encode() + b"\r\n"
    sboms = incoming(SPDX, spdx), incoming(CYCLONEDX, cdx)
    upload = make_upload(sboms=sboms)

    result = SnapshotIngestService(tmp_path, SnapshotUploadLimits()).ingest(upload)

    assert not upload.archive.closed and all(not sbom.stream.closed for sbom in sboms)
    snapshot = await LocalSnapshotReader(tmp_path, {PROJECT}).open(PROJECT, result.snapshot_id)
    assert snapshot.manifest.origin == upload.origin
    assert {
        sbom.media_type: await snapshot.read_blob(sbom.blob) for sbom in snapshot.manifest.sboms
    } == {SPDX: spdx, CYCLONEDX: cdx}


def test_platform_changes_identity_with_sbom_bound_to_the_image(tmp_path: Path) -> None:
    service = SnapshotIngestService(tmp_path, SnapshotUploadLimits())
    image = OciImageRef(reference="demo@sha256:" + "c" * 64)
    results = []
    for architecture in ("amd64", "arm64"):
        sbom = incoming(CYCLONEDX, json.dumps(CDX_DOC).encode())
        binding = SbomBinding(
            media_type=sbom.media_type,
            blob_sha256=sbom.sha256,
            subject=OciImageSubject(image=image),
        )
        upload = replace(
            make_upload(sboms=(sbom,)),
            image=image,
            origin=SnapshotOrigin(
                repository_id="repo",
                image_platform=OciPlatform(os="linux", architecture=architecture),
                sbom_bindings=(binding,),
            ),
        )
        results.append(service.ingest(upload))

    assert all(result.created for result in results)
    assert results[0].snapshot_id != results[1].snapshot_id


@pytest.mark.parametrize(
    ("media_type", "content"),
    [
        (SPDX, b"{bad"),
        (SPDX, b"[]"),
        (SPDX, b'{"spdxVersion":"SPDX-2.3"}'),
        (SPDX, json.dumps(SPDX_DOC | {"spdxVersion": "SPDX-2.2"}).encode()),
        (
            SPDX,
            json.dumps(SPDX_DOC | {"documentNamespace": "https://example.invalid/#part"}).encode(),
        ),
        (SPDX, json.dumps(SPDX_DOC | {"SPDXID": "SPDXRef-package"}).encode()),
        (SPDX, json.dumps(CDX_DOC).encode()),
        (CYCLONEDX, json.dumps(CDX_DOC | {"specVersion": "1.3"}).encode()),
        (CYCLONEDX, json.dumps(CDX_DOC | {"specVersion": "1.8"}).encode()),
        (CYCLONEDX, json.dumps(CDX_DOC | {"specVersion": "1.4"}).encode()),
        (CYCLONEDX, json.dumps(CDX_DOC | {"version": True}).encode()),
        (CYCLONEDX, json.dumps(CDX_DOC | {"serialNumber": "wrong"}).encode()),
        (CYCLONEDX, b'{"bomFormat":"CycloneDX","specVersion":"1.7","version":NaN}'),
        (CYCLONEDX, b'{"bomFormat":"CycloneDX","specVersion":"1.8","specVersion":"1.7"}'),
    ],
)
def test_invalid_sbom_aborts_before_opening_archive(
    tmp_path: Path, media_type: SbomMediaType, content: bytes
) -> None:
    sbom = incoming(media_type, content)
    upload = make_upload(sboms=(sbom,))
    with pytest.raises(SnapshotUploadError, match=r"^invalid_sbom$"):
        SnapshotIngestService(tmp_path, SnapshotUploadLimits(), staging_dir=tmp_path).ingest(upload)

    assert upload.archive.tell() == 0
    assert not upload.archive.closed and not sbom.stream.closed
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("binding_case", ["missing", "wrong_revision", "wrong_image"])
def test_sbom_binding_mismatch_is_rejected_before_registration(
    tmp_path: Path, binding_case: str
) -> None:
    sbom = incoming(CYCLONEDX, json.dumps(CDX_DOC).encode())
    upload = make_upload(sboms=(sbom,))
    if binding_case == "missing":
        bindings = ()
    else:
        subject = (
            RevisionSubject(revision="b" * 40)
            if binding_case == "wrong_revision"
            else OciImageSubject(image=OciImageRef(reference="demo@sha256:" + "c" * 64))
        )
        bindings = (SbomBinding(media_type=CYCLONEDX, blob_sha256=sbom.sha256, subject=subject),)
    upload = replace(upload, origin=SnapshotOrigin(repository_id="repo", sbom_bindings=bindings))

    with pytest.raises(SnapshotUploadError, match=r"^invalid_snapshot_metadata$"):
        SnapshotIngestService(tmp_path, SnapshotUploadLimits()).ingest(upload)

    assert not project_snapshot_store(tmp_path, PROJECT).manifests.exists()


@pytest.mark.parametrize("part", ["sbom", "archive"])
def test_wrong_hash_is_rejected_without_publishing(tmp_path: Path, part: str) -> None:
    sbom = incoming(CYCLONEDX, json.dumps(CDX_DOC).encode())
    if part == "sbom":
        sbom = replace(sbom, sha256="0" * 64)
    upload = make_upload(sboms=(sbom,))
    if part == "archive":
        upload = replace(upload, archive_sha256="0" * 64)

    with pytest.raises(SnapshotUploadError, match=rf"^{part}_sha256_mismatch$"):
        SnapshotIngestService(tmp_path, SnapshotUploadLimits()).ingest(upload)

    assert not project_snapshot_store(tmp_path, PROJECT).manifests.exists()


@pytest.mark.parametrize("budget", ["sbom_count", "sbom_bytes", "combined_count", "combined_bytes"])
def test_ingest_checks_individual_sbom_and_aggregate_snapshot_limits(
    tmp_path: Path, budget: str
) -> None:
    content = json.dumps(CDX_DOC).encode()
    sboms = tuple(incoming(CYCLONEDX, content) for _ in range(2 if budget == "sbom_count" else 1))
    upload = make_upload((("code", b"abc"),), sboms=sboms)
    options = {
        "max_sboms": 1,
        "max_files": 1 if budget == "combined_count" else 2,
        "max_file_bytes": 3,
        "max_sbom_bytes": len(content) - 1 if budget == "sbom_bytes" else len(content),
        "max_snapshot_bytes": len(content) + (2 if budget == "combined_bytes" else 3),
    }
    with pytest.raises(SnapshotUploadError, match=r"^upload_limit_exceeded$"):
        SnapshotIngestService(tmp_path, SnapshotUploadLimits(**options)).ingest(upload)

    assert not project_snapshot_store(tmp_path, PROJECT).manifests.exists()


def test_sbom_can_use_entire_snapshot_budget_with_empty_archive(tmp_path: Path) -> None:
    data = json.dumps(CDX_DOC).encode()
    upload = make_upload((), sboms=(incoming(CYCLONEDX, data),))
    limits = SnapshotUploadLimits(
        max_sboms=1,
        max_files=1,
        max_file_bytes=1,
        max_sbom_bytes=len(data),
        max_snapshot_bytes=len(data),
    )

    assert SnapshotIngestService(tmp_path, limits).ingest(upload).created
