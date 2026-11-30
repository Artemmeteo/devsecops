import asyncio
import json
import logging
import tarfile
import threading
from collections.abc import AsyncIterator
from hashlib import sha256
from io import BytesIO
from pathlib import Path

import pytest
from fastapi import FastAPI

from agenticsec.app import create_app
from agenticsec.config import Settings
from agenticsec.project_inputs.ingest import SnapshotIngestService, SnapshotUpload
from agenticsec.project_inputs.limits import SnapshotUploadLimits
from agenticsec.project_inputs.local_reader import LocalSnapshotReader
from agenticsec.project_inputs.store import SnapshotRegistration
from agenticsec.services.project_access import ProjectUploadGrant
from tests.conftest import serve_app
from tests.fakes import DATABASE_DSN, create_healthy_pool

URL = "/api/v1/projects/demo/snapshots"
REVISION = "f" * 40
CREDENTIAL = "demo-client-credential"
HEADERS = {"Authorization": f"Bearer {CREDENTIAL}"}
FILENAME = "private-client-filename"
SOURCE = b"synthetic-private-source"
SBOM = b'{"bomFormat":"CycloneDX","specVersion":"1.7"}\n'
MEDIA = "application/vnd.cyclonedx+json"


def application(root: Path | None, limits: SnapshotUploadLimits | None = None) -> FastAPI:
    return create_app(
        Settings(
            database_dsn=DATABASE_DSN,
            snapshot_root=root,
            snapshot_upload_limits=limits or SnapshotUploadLimits(),
            snapshot_upload_grants=(
                ProjectUploadGrant(
                    project_id="demo", token_sha256=sha256(CREDENTIAL.encode()).hexdigest()
                ),
            ),
        ),
        create_healthy_pool,
    )


def files(
    archive: bytes | None = None, digest: str | None = None
) -> list[tuple[str, tuple[str, bytes, str]]]:
    if archive is None:
        stream = BytesIO()
        with tarfile.open(mode="w:gz", fileobj=stream) as writer:
            member = tarfile.TarInfo("src/demo.txt")
            member.size = len(SOURCE)
            writer.addfile(member, BytesIO(SOURCE))
        archive = stream.getvalue()
    metadata = {
        "repository_id": "demo-repo",
        "revision": REVISION,
        "archive_sha256": digest or sha256(archive).hexdigest(),
        "sboms": [
            {
                "part_name": "inventory",
                "sha256": sha256(SBOM).hexdigest(),
                "media_type": MEDIA,
                "subject": {"kind": "revision", "revision": REVISION},
            }
        ],
    }
    return [
        ("archive", (FILENAME, archive, "application/gzip")),
        ("metadata", (FILENAME, json.dumps(metadata).encode(), "application/json")),
        ("inventory", (FILENAME, SBOM, MEDIA)),
    ]


async def forbidden_body() -> AsyncIterator[bytes]:
    pytest.fail("Request body consumed before admission")
    yield b""


async def test_receipt_can_be_retried_and_read_by_worker(tmp_path: Path) -> None:
    parts = files()
    async with serve_app(application(tmp_path)) as client:
        first = await client.post(URL, files=parts, headers=HEADERS)
        repeat = await client.post(URL, files=parts, headers=HEADERS)
    assert first.status_code == 201
    assert repeat.status_code == 200
    snapshot_id = first.json()["snapshot_id"]
    assert first.json() == repeat.json() == {"revision": REVISION, "snapshot_id": snapshot_id}

    snapshot = await LocalSnapshotReader(tmp_path, {"demo"}).open("demo", snapshot_id)
    (file,) = snapshot.manifest.files
    (sbom,) = snapshot.manifest.sboms
    assert file.path == "src/demo.txt"
    assert await snapshot.read_blob(file.blob) == SOURCE
    assert await snapshot.read_blob(sbom.blob) == SBOM


@pytest.mark.parametrize(
    ("project", "authorization", "status", "code"),
    [
        ("demo", "", 401, "invalid_token"),
        ("demo", "Bearer unknown-credential", 401, "invalid_token"),
        ("other", HEADERS["Authorization"], 403, "project_access_denied"),
    ],
)
async def test_authorization_precedes_reading_body(
    tmp_path, caplog, project, authorization, status, code
) -> None:
    caplog.set_level(logging.DEBUG)
    headers = {"Authorization": authorization} if authorization else {}
    async with serve_app(application(tmp_path)) as client:
        response = await client.post(
            f"/api/v1/projects/{project}/snapshots", headers=headers, content=forbidden_body()
        )
    assert response.status_code == status
    assert response.json() == {"code": code}
    if status == 401:
        assert response.headers["www-authenticate"] == "Bearer"
    assert CREDENTIAL not in caplog.text and "unknown-credential" not in caplog.text


@pytest.mark.parametrize(
    ("digest", "code"), [(None, "invalid_archive"), ("0" * 64, "archive_sha256_mismatch")]
)
async def test_archive_error_is_safe(tmp_path, caplog, digest, code) -> None:
    caplog.set_level(logging.DEBUG)
    async with serve_app(application(tmp_path)) as client:
        response = await client.post(URL, files=files(SOURCE, digest), headers=HEADERS)
    assert response.status_code == 422
    assert response.json() == {"code": code}
    for private in (SOURCE.decode(), CREDENTIAL, FILENAME, SBOM.decode().strip()):
        assert private not in caplog.text + response.text


@pytest.mark.parametrize("broken", [False, True])
async def test_disabled_or_unusable_storage_preserves_health_and_version(tmp_path, broken) -> None:
    root = None
    if broken:
        root = tmp_path
        (root / ".tmp").write_text("not a directory")
    async with serve_app(application(root)) as client:
        if broken:
            unauthenticated = await client.post(URL, content=forbidden_body())
            assert unauthenticated.status_code == 401
        response = await client.post(URL, headers=HEADERS, content=forbidden_body())
        assert response.status_code == 503
        assert response.json() == {"code": "snapshot_ingest_unavailable"}
        for path in ("/healthz", "/api/v1/health", "/api/v1/version"):
            assert (await client.get(path)).status_code == 200


async def test_storage_failure_during_registration_returns_safe_error(
    tmp_path, monkeypatch, caplog
) -> None:
    def fail(self, upload):
        raise OSError(FILENAME)

    monkeypatch.setattr(SnapshotIngestService, "ingest", fail)
    async with serve_app(application(tmp_path)) as client:
        response = await client.post(URL, headers=HEADERS, files=files())
    assert response.status_code == 503
    assert response.json() == {"code": "snapshot_ingest_unavailable"}
    assert FILENAME not in caplog.text


async def test_http_body_errors(tmp_path) -> None:
    headers = HEADERS | {"Content-Type": "multipart/form-data; boundary=demo"}
    limits = SnapshotUploadLimits(body_timeout_seconds=0.05)

    async def slow() -> AsyncIterator[bytes]:
        await asyncio.Event().wait()
        yield b""

    async with serve_app(application(tmp_path, limits)) as client:
        unsupported = await client.post(URL, json={"example": True}, headers=HEADERS)
        incomplete = await client.post(URL, content=b"--demo\r\n", headers=headers)
        timeout = await client.post(URL, content=slow(), headers=headers)
        excess = await client.post(
            URL,
            content=b"body",
            headers=headers | {"Content-Length": str(limits.max_body_bytes + 1)},
        )
    for response, status, code in (
        (unsupported, 415, "unsupported_media_type"),
        (incomplete, 400, "invalid_multipart"),
        (timeout, 408, "upload_timeout"),
        (excess, 413, "upload_limit_exceeded"),
    ):
        assert response.status_code == status
        assert response.json() == {"code": code}


async def test_cancelled_request_keeps_files_and_slot_until_worker_finishes(
    tmp_path, monkeypatch
) -> None:
    started = asyncio.Event()
    release = threading.Event()
    loop = asyncio.get_running_loop()
    captured: list[SnapshotUpload] = []
    worker_read = threading.Event()

    def blocked(self, upload: SnapshotUpload) -> SnapshotRegistration:
        captured.append(upload)
        loop.call_soon_threadsafe(started.set)
        assert release.wait(5)
        if upload.archive.read(2) == b"\x1f\x8b" and upload.sboms[0].stream.read() == SBOM:
            worker_read.set()
        return SnapshotRegistration("b" * 64, True)

    monkeypatch.setattr(SnapshotIngestService, "ingest", blocked)
    async with serve_app(
        application(tmp_path, SnapshotUploadLimits(max_concurrent_uploads=1))
    ) as client:
        request = asyncio.create_task(client.post(URL, headers=HEADERS, files=files()))
        try:
            await asyncio.wait_for(started.wait(), timeout=3)
            request.cancel()
            await asyncio.sleep(0)
            overloaded = await client.post(URL, headers=HEADERS, content=forbidden_body())
            assert overloaded.status_code == 503
            assert overloaded.json() == {"code": "snapshot_ingest_overloaded"}
            assert int(overloaded.headers["retry-after"]) > 0
            assert not captured[0].archive.closed
        finally:
            release.set()
        with pytest.raises(asyncio.CancelledError):
            await request
        assert worker_read.is_set()
        assert captured[0].archive.closed and captured[0].sboms[0].stream.closed
        assert (await client.post(URL, headers=HEADERS, files=files())).status_code == 201
