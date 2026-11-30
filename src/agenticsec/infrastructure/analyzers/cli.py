import asyncio
import os
import signal
from collections.abc import Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

_CHUNK = 16 * 1024


class CliLimits(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True, allow_inf_nan=False)

    timeout_seconds: float = Field(default=60, gt=0)
    max_stdout_bytes: int = Field(default=1024**2, ge=0)
    max_stderr_bytes: int = Field(default=1024**2, ge=0)
    stop_grace_seconds: float = Field(default=1, ge=0)


@dataclass(frozen=True)
class CliResult:
    exit_code: int
    stdout: bytes = field(repr=False)
    stderr: bytes = field(repr=False)


class CliTimeoutError(TimeoutError):
    """The command exceeded its execution deadline."""


class CliOutputLimitError(ValueError):
    """A captured stream exceeded its byte budget."""


async def _read_stream(
    stream: asyncio.StreamReader, limit: int, overflow: asyncio.Future[None]
) -> bytes:
    output = bytearray()
    while chunk := await stream.read(_CHUNK):
        if overflow.done():
            continue  # Drain both pipes through shutdown without retaining further bytes.
        if len(output) + len(chunk) > limit:
            overflow.set_result(None)
        else:
            output.extend(chunk)
    return bytes(output)


async def _stop_process(process: asyncio.subprocess.Process, grace: float) -> None:
    if os.name == "posix":
        # The leader can already have exited while a descendant still holds a pipe.
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        await asyncio.sleep(grace)
        with suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
    elif process.returncode is None:
        with suppress(ProcessLookupError):
            process.terminate()
        try:
            async with asyncio.timeout(grace):
                await process.wait()
        except TimeoutError:
            with suppress(ProcessLookupError):
                process.kill()


async def _run_process(
    argv: tuple[str, ...],
    cwd: Path,
    env: dict[str, str],
    limits: CliLimits,
    cancelled: asyncio.Future[None],
) -> CliResult:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + limits.timeout_seconds
    try:
        process = await asyncio.create_subprocess_exec(
            *argv,
            cwd=cwd,
            env=env,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=os.name == "posix",
            limit=_CHUNK,
        )
    except OSError, ValueError, TypeError:
        raise OSError("cli_start_failed") from None

    assert process.stdout is not None and process.stderr is not None  # noqa: S101 - requested PIPEs.
    overflow = loop.create_future()
    stdout = asyncio.create_task(_read_stream(process.stdout, limits.max_stdout_bytes, overflow))
    stderr = asyncio.create_task(_read_stream(process.stderr, limits.max_stderr_bytes, overflow))
    exited = asyncio.create_task(process.wait())
    finished = asyncio.gather(exited, stdout, stderr)
    completed = False
    try:
        done, _ = await asyncio.wait(
            (finished, overflow, cancelled),
            timeout=max(0, deadline - loop.time()),
            return_when=asyncio.FIRST_COMPLETED,
        )
        if cancelled in done:
            raise asyncio.CancelledError
        if overflow in done:
            raise CliOutputLimitError("cli_output_limit_exceeded")
        if finished not in done:
            raise CliTimeoutError("cli_timeout")
        code, out, err = finished.result()
        completed = True
    finally:
        if not completed:
            await _stop_process(process, limits.stop_grace_seconds)
            await asyncio.gather(finished, exited, stdout, stderr, return_exceptions=True)
    return CliResult(code, out, err)


async def run_cli(
    argv: Sequence[str], *, cwd: Path, env: Mapping[str, str], limits: CliLimits
) -> CliResult:
    """Run the absolute executable selected by trusted adapter configuration."""
    if isinstance(argv, str) or not argv or not os.path.isabs(argv[0]):
        raise ValueError("cli_absolute_executable_required")
    cancelled = asyncio.get_running_loop().create_future()
    # One task owns spawning and reaping, including cancellation during subprocess creation.
    owner = asyncio.create_task(_run_process(tuple(argv), cwd, dict(env), limits, cancelled))
    try:
        return await asyncio.shield(owner)
    except asyncio.CancelledError:
        cancelled.set_result(None)
        while not owner.done():
            try:
                await asyncio.wait((owner,))
            except asyncio.CancelledError:
                continue
        if not owner.cancelled():
            owner.exception()
        raise
