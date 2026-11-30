import asyncio
import json
from tempfile import SpooledTemporaryFile

import pytest
from starlette import formparsers
from starlette.requests import Request

from agenticsec.api.snapshot_multipart import read_snapshot_multipart
from agenticsec.project_inputs.limits import SnapshotUploadLimits
from agenticsec.project_inputs.upload_errors import SnapshotUploadError

BOUNDARY = b"snapshot-test"
REVISION = "a" * 40
METADATA = {
    "archive_sha256": "b" * 64,
    "repository_id": "repo",
    "revision": REVISION,
    "image": {
        "image": {"reference": "demo@sha256:" + "d" * 64},
        "platform": {"architecture": "arm64", "os": "linux"},
    },
    "sboms": [
        {
            "part_name": "bom",
            "media_type": "application/spdx+json",
            "sha256": "c" * 64,
            "subject": {"kind": "revision", "revision": REVISION},
        }
    ],
}
LIMITS = SnapshotUploadLimits()


def part(name, data, filename="../unused", content_type="application/octet-stream"):
    disposition = f'Content-Disposition: form-data; name="{name}"'
    if filename is not None:
        disposition += f'; filename="{filename}"'
    return (
        b"--"
        + BOUNDARY
        + b"\r\n"
        + disposition.encode()
        + f"\r\nContent-Type: {content_type}\r\n\r\n".encode()
        + data
        + b"\r\n"
    )


ARCHIVE = part("archive", b"archive bytes")
META = part("metadata", json.dumps(METADATA).encode(), content_type="application/json")
BOM = part("bom", b"sbom bytes")
END = b"--" + BOUNDARY + b"--\r\n"


def request(chunks, *, content_type=b"multipart/form-data; boundary=snapshot-test", length=None):
    headers = [(b"content-type", content_type)]
    if length is not None:
        headers.append((b"content-length", str(length).encode()))
    stream = iter(chunks)

    async def receive():
        chunk = next(stream, b"")
        return {"type": "http.request", "body": chunk, "more_body": bool(chunk)}

    return Request({"type": "http", "headers": headers}, receive)


@pytest.fixture
def spools(monkeypatch):
    opened = []

    def temporary(*args, **kwargs):
        stream = SpooledTemporaryFile(*args, **kwargs)
        opened.append(stream)
        return stream

    monkeypatch.setattr(formparsers, "SpooledTemporaryFile", temporary)
    return opened


async def test_file_parts_are_borrowed_in_context_and_converted_to_domain_types(spools):
    wire = ARCHIVE + META + BOM + END
    incoming = request([wire[i : i + 23] for i in range(0, len(wire), 23)], length=len(wire))
    async with read_snapshot_multipart(incoming, "demo", LIMITS) as upload:
        assert all(not file.closed for file in spools)
        assert upload.project_id == "demo" and upload.revision == REVISION
        assert upload.archive.read() == b"archive bytes" and upload.archive_sha256 == "b" * 64
        assert upload.image.reference == METADATA["image"]["image"]["reference"]
        assert upload.origin.repository_id == "repo"
        assert upload.origin.image_platform.architecture == "arm64"
        [sbom] = upload.sboms
        [binding] = upload.origin.sbom_bindings
        assert sbom.stream.read() == b"sbom bytes"
        assert sbom.sha256 == binding.blob_sha256 == "c" * 64
        assert sbom.media_type == binding.media_type == "application/spdx+json"
        assert binding.subject.revision == REVISION

    assert len(spools) == 3 and all(file.closed for file in spools)


@pytest.mark.parametrize(
    "wire",
    [
        ARCHIVE + ARCHIVE + META + BOM + END,
        ARCHIVE + META + META + BOM + END,
        ARCHIVE + META + BOM + BOM + END,
        ARCHIVE + META + END,
        META + BOM + END,
        ARCHIVE + BOM + END,
        ARCHIVE + META + BOM + part("extra", b"?") + END,
        ARCHIVE + BOM + META + END,
        ARCHIVE + part("metadata", b"{}", filename=None) + END,
        ARCHIVE + META + BOM,
        ARCHIVE + META + BOM + END[:-4],
        ARCHIVE + META + BOM + part("unfinished", b"ignored"),
    ],
)
async def test_invalid_form_rejected_and_all_spools_closed(wire, spools):
    with pytest.raises(SnapshotUploadError, match=r"^invalid_multipart$"):
        async with read_snapshot_multipart(request([wire]), "demo", LIMITS):
            pytest.fail("invalid form reached consumer")
    assert spools and all(file.closed for file in spools)


@pytest.mark.parametrize(
    "data",
    [
        b"not JSON: private",
        b"{}",
        b'{"private":"\xff"}',
        json.dumps(METADATA | {"revision": "private"}).encode(),
    ],
)
async def test_invalid_metadata_has_safe_error(data, spools):
    with pytest.raises(SnapshotUploadError, match=r"^invalid_snapshot_metadata$"):
        async with read_snapshot_multipart(
            request([ARCHIVE, part("metadata", data), END]), "p", LIMITS
        ):
            pytest.fail("invalid metadata reached consumer")
    assert spools and all(file.closed for file in spools)


@pytest.mark.parametrize("declared", [None, 1])
async def test_actual_body_limit_is_checked_during_receipt(declared, spools):
    limit = len(ARCHIVE) + 10
    limits = SnapshotUploadLimits(
        max_body_bytes=limit,
        max_archive_bytes=limit,
        max_metadata_bytes=limit,
        max_sbom_bytes=limit,
    )
    with pytest.raises(SnapshotUploadError, match=r"^upload_limit_exceeded$"):
        async with read_snapshot_multipart(
            request([ARCHIVE, META, BOM, END], length=declared), "p", limits
        ):
            pytest.fail("oversized body reached consumer")
    assert len(spools) == 1 and spools[0].closed


@pytest.mark.parametrize(
    "settings",
    [
        {"max_archive_bytes": 3},
        {"max_metadata_bytes": 16},
        {"max_sbom_bytes": 3},
    ],
)
async def test_each_file_part_has_its_own_size_limit(settings, spools):
    with pytest.raises(SnapshotUploadError, match=r"^upload_limit_exceeded$"):
        async with read_snapshot_multipart(
            request([ARCHIVE, META, BOM, END]), "p", SnapshotUploadLimits(**settings)
        ):
            pytest.fail("oversized part reached consumer")
    assert spools and all(file.closed for file in spools)


async def test_limits_on_declared_and_actual_sbom_count(spools):
    meta = METADATA | {"sboms": METADATA["sboms"] + [METADATA["sboms"][0] | {"part_name": "more"}]}
    for extra in (b"", part("more", b"x")):
        wire = ARCHIVE + part("metadata", json.dumps(meta).encode()) + BOM + extra + END
        with pytest.raises(SnapshotUploadError, match=r"^upload_limit_exceeded$"):
            async with read_snapshot_multipart(
                request([wire]), "demo", SnapshotUploadLimits(max_sboms=1)
            ):
                pytest.fail("excessive SBOM count")
    assert all(file.closed for file in spools)


@pytest.mark.parametrize("cause", ["cancel", "timeout"])
async def test_inflight_receive_failure_closes_partial_file(cause, spools):
    waiting = asyncio.Event()
    incoming = request([])

    async def receive():
        if not spools:
            return {"type": "http.request", "body": ARCHIVE, "more_body": True}
        waiting.set()
        await asyncio.Future()

    incoming = Request(incoming.scope, receive)
    limits = SnapshotUploadLimits(body_timeout_seconds=0.05 if cause == "timeout" else 30)

    async def parse():
        async with read_snapshot_multipart(incoming, "demo", limits):
            pytest.fail("incomplete request")

    task = asyncio.create_task(parse())
    await asyncio.wait_for(waiting.wait(), 1)
    if cause == "cancel":
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    else:
        with pytest.raises(SnapshotUploadError, match=r"^upload_timeout$"):
            await task
    assert len(spools) == 1 and spools[0].closed


async def test_consumer_exception_closes_files_and_retains_its_type(spools):
    with pytest.raises(TimeoutError, match="consumer"):
        async with read_snapshot_multipart(request([ARCHIVE, META, BOM, END]), "p", LIMITS):
            raise TimeoutError("consumer")
    assert len(spools) == 3 and all(file.closed for file in spools)


async def test_closed_disk_spool_after_invalid_metadata(spools, monkeypatch):
    monkeypatch.setattr(formparsers.MultiPartParser, "spool_max_size", 1)
    with pytest.raises(SnapshotUploadError, match=r"^invalid_snapshot_metadata$"):
        async with read_snapshot_multipart(
            request([ARCHIVE, part("metadata", b"invalid JSON"), END]), "p", LIMITS
        ):
            pytest.fail("invalid metadata reached consumer")
    assert len(spools) == 2 and all(file.closed for file in spools)


async def test_metadata_then_archive_without_optional_parts():
    data = dict(METADATA)
    del data["image"], data["sboms"]
    wire = part("metadata", json.dumps(data).encode()) + ARCHIVE + END
    async with read_snapshot_multipart(request([wire]), "p", LIMITS) as upload:
        assert upload.sboms == () and upload.origin.sbom_bindings == ()
        assert upload.image is None and upload.origin.image_platform is None


@pytest.mark.parametrize(
    ("header", "length", "code"),
    [
        (b"application/json", None, "invalid_multipart"),
        (b"multipart/form-data", None, "invalid_multipart"),
        (b"multipart/form-data; boundary=snapshot-test", "-1", "invalid_multipart"),
        (b"multipart/form-data; boundary=snapshot-test", 10**12, "upload_limit_exceeded"),
        (b"multipart/form-data; boundary=snapshot-test", 1, "invalid_multipart"),
    ],
)
async def test_invalid_request_headers(header, length, code):
    incoming = request([ARCHIVE + META + BOM + END], content_type=header, length=length)
    with pytest.raises(SnapshotUploadError) as caught:
        async with read_snapshot_multipart(incoming, "p", LIMITS):
            pytest.fail("invalid request reached consumer")
    assert caught.value.code == code
