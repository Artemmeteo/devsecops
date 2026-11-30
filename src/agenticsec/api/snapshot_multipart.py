import asyncio
from collections.abc import AsyncGenerator, AsyncIterator
from contextlib import asynccontextmanager

from pydantic import ValidationError
from python_multipart.exceptions import FormParserError
from python_multipart.multipart import parse_options_header
from starlette.datastructures import FormData, Headers, UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser
from starlette.requests import ClientDisconnect, Request

from agenticsec.project_inputs.ingest import IncomingSbom, SnapshotUpload
from agenticsec.project_inputs.limits import SnapshotUploadLimits
from agenticsec.project_inputs.models import SbomBinding, SnapshotOrigin
from agenticsec.project_inputs.upload_errors import SnapshotUploadError

from .project_schemas import SnapshotUploadMetadata


async def _body(request: Request, maximum: int, deadline: float) -> AsyncGenerator[bytes]:
    declared = request.headers.get("content-length")
    length = None
    if declared is not None:
        if not declared.isascii() or not declared.isdecimal():
            raise SnapshotUploadError("invalid_multipart")
        digits = declared.lstrip("0") or "0"
        if len(digits) > len(str(maximum)) or int(digits) > maximum:
            raise SnapshotUploadError("upload_limit_exceeded")
        length = int(digits)

    loop = asyncio.get_running_loop()
    size = 0
    async for chunk in request.stream():
        if loop.time() >= deadline:
            raise SnapshotUploadError("upload_timeout")
        size += len(chunk)
        if size > maximum:
            raise SnapshotUploadError("upload_limit_exceeded")
        yield chunk
    if length is not None and size != length:
        raise SnapshotUploadError("invalid_multipart")


class _SnapshotParser(MultiPartParser):
    def __init__(
        self, headers: Headers, stream: AsyncGenerator[bytes], limits: SnapshotUploadLimits
    ) -> None:
        super().__init__(headers, stream, max_files=2 + limits.max_sboms, max_fields=0)
        self.limits = limits
        self.complete = False
        self._parts = 0
        self._part_size = 0
        self._part_limit = 0

    def on_part_begin(self) -> None:
        self._parts += 1
        if self._parts > self.max_files:
            raise SnapshotUploadError("upload_limit_exceeded")
        self._part_size = 0
        super().on_part_begin()

    def on_headers_finished(self) -> None:
        super().on_headers_finished()
        name = self._current_part.field_name
        if name == "archive":
            self._part_limit = self.limits.max_archive_bytes
        elif name == "metadata":
            self._part_limit = self.limits.max_metadata_bytes
        else:
            self._part_limit = self.limits.max_sbom_bytes

    def on_part_data(self, data: bytes, start: int, end: int) -> None:
        self._part_size += end - start
        if self._part_size > self._part_limit:
            raise SnapshotUploadError("upload_limit_exceeded")
        super().on_part_data(data, start, end)

    def on_end(self) -> None:
        self.complete = True

    def close_files(self) -> None:
        # An incomplete last part can have a spool without an entry in FormData.
        for spool in self._files_to_close_on_error:
            spool.close()


async def _upload(form: FormData, project_id: str, limits: SnapshotUploadLimits) -> SnapshotUpload:
    parts: dict[str, UploadFile] = {}
    for name, value in form.multi_items():
        if name in parts or not isinstance(value, UploadFile):
            raise SnapshotUploadError("invalid_multipart")
        parts[name] = value
    if set(tuple(parts)[:2]) != {"archive", "metadata"}:
        raise SnapshotUploadError("invalid_multipart")

    metadata_file = parts.pop("metadata")
    archive = parts.pop("archive")
    if metadata_file.size is None or metadata_file.size > limits.max_metadata_bytes:
        raise SnapshotUploadError("upload_limit_exceeded")
    raw = await metadata_file.read(limits.max_metadata_bytes + 1)
    try:
        metadata = SnapshotUploadMetadata.model_validate_json(raw.decode("utf-8"))
    except UnicodeError, ValidationError:
        raise SnapshotUploadError("invalid_snapshot_metadata") from None
    if len(metadata.sboms) > limits.max_sboms:
        raise SnapshotUploadError("upload_limit_exceeded")
    if parts.keys() != {sbom.part_name for sbom in metadata.sboms}:
        raise SnapshotUploadError("invalid_multipart")
    try:
        origin = SnapshotOrigin(
            repository_id=metadata.repository_id,
            image_platform=metadata.image.platform if metadata.image else None,
            sbom_bindings=tuple(
                SbomBinding(
                    media_type=sbom.media_type, blob_sha256=sbom.sha256, subject=sbom.subject
                )
                for sbom in metadata.sboms
            ),
        )
    except ValidationError:
        raise SnapshotUploadError("invalid_snapshot_metadata") from None
    return SnapshotUpload(
        project_id=project_id,
        revision=metadata.revision,
        archive=archive.file,
        archive_sha256=metadata.archive_sha256,
        image=metadata.image.image if metadata.image else None,
        origin=origin,
        sboms=tuple(
            IncomingSbom(sbom.media_type, sbom.sha256, parts[sbom.part_name].file)
            for sbom in metadata.sboms
        ),
    )


@asynccontextmanager
async def read_snapshot_multipart(
    request: Request, project_id: str, limits: SnapshotUploadLimits
) -> AsyncIterator[SnapshotUpload]:
    """Read file parts after authorization and lend their streams for the context lifetime."""
    media_type, params = parse_options_header(request.headers.get("content-type"))
    if media_type.lower() != b"multipart/form-data" or not params.get(b"boundary"):
        raise SnapshotUploadError("invalid_multipart")
    loop = asyncio.get_running_loop()
    deadline = loop.time() + limits.body_timeout_seconds
    parser = _SnapshotParser(
        request.headers, _body(request, limits.max_body_bytes, deadline), limits
    )
    try:
        try:
            async with asyncio.timeout_at(deadline):
                form = await parser.parse()
        except TimeoutError:
            raise SnapshotUploadError("upload_timeout") from None
        except MultiPartException, FormParserError, ClientDisconnect, UnicodeError:
            raise SnapshotUploadError("invalid_multipart") from None
        if loop.time() >= deadline:
            raise SnapshotUploadError("upload_timeout")
        if not parser.complete:
            raise SnapshotUploadError("invalid_multipart")
        yield await _upload(form, project_id, limits)
    finally:
        parser.close_files()
