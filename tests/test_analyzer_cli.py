import asyncio
import os
import sys
from collections.abc import Callable
from textwrap import dedent

import pytest

from agenticsec.infrastructure.analyzers.cli import (
    CliLimits,
    CliOutputLimitError,
    CliTimeoutError,
    run_cli,
)


async def test_nonzero_exit_preserves_separate_streams_and_explicit_environment(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("PARENT_ONLY", "private")
    (tmp_path / "input").write_bytes(b"project")
    program = """
        import os, sys
        from pathlib import Path

        assert sys.stdin.buffer.read() == b''
        assert 'PARENT_ONLY' not in os.environ
        assert sys.argv[1] == 'a b;$x'
        sys.stdout.buffer.write(Path('input').read_bytes())
        sys.stderr.buffer.write(os.environ['MARKER'].encode())
        sys.exit(17)
    """
    result = await run_cli(
        [sys.executable, "-c", dedent(program), "a b;$x"],
        cwd=tmp_path,
        env={"MARKER": "explicit"},
        limits=CliLimits(),
    )
    assert (result.exit_code, result.stdout, result.stderr) == (17, b"project", b"explicit")


async def test_both_streams_drain_beyond_pipe_capacity_at_exact_limits(tmp_path):
    size = 512 * 1024
    program = (
        f"import sys; sys.stderr.buffer.write(b'e'*{size}); sys.stdout.buffer.write(b'o'*{size})"
    )
    result = await run_cli(
        [sys.executable, "-c", program],
        cwd=tmp_path,
        env={},
        limits=CliLimits(max_stdout_bytes=size, max_stderr_bytes=size),
    )
    assert (result.exit_code, result.stdout, result.stderr) == (0, b"o" * size, b"e" * size)


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
async def test_total_output_limit_stops_running_process(tmp_path, stream, caplog):
    program = f"""
        import sys, time
        for _ in range(33):
            sys.{stream}.buffer.write(b'private-output!!' * 1024)
            sys.{stream}.flush()
        time.sleep(30)
    """
    async with asyncio.timeout(5):
        with pytest.raises(CliOutputLimitError) as exc:
            await run_cli(
                [sys.executable, "-c", dedent(program), "private-arg"],
                cwd=tmp_path,
                env={"KEY": "private-env"},
                limits=CliLimits(
                    max_stdout_bytes=512 * 1024,
                    max_stderr_bytes=512 * 1024,
                    stop_grace_seconds=0.05,
                ),
            )
    assert str(exc.value) == "cli_output_limit_exceeded"
    assert "private" not in caplog.text


async def test_timeout_with_closed_output_waits_for_process(tmp_path):
    with pytest.raises(CliTimeoutError, match=r"^cli_timeout$"):
        await run_cli(
            [sys.executable, "-c", "import os,time; os.close(1); os.close(2); time.sleep(30)"],
            cwd=tmp_path,
            env={},
            limits=CliLimits(timeout_seconds=0.1, stop_grace_seconds=0.02),
        )


async def test_launch_errors_hide_private_arguments_and_paths(tmp_path):
    with pytest.raises(ValueError, match=r"^cli_absolute_executable_required$"):
        await run_cli(["relative"], cwd=tmp_path, env={}, limits=CliLimits())
    with pytest.raises(OSError, match=r"^cli_start_failed$"):
        await run_cli(
            [str(tmp_path / "private-name"), "private-arg"],
            cwd=tmp_path,
            env={"KEY": "private-env"},
            limits=CliLimits(),
        )


async def test_cancellation_during_spawn_waits_for_reaping(tmp_path, monkeypatch):
    spawned, release = asyncio.Event(), asyncio.Event()
    spawn = asyncio.create_subprocess_exec
    processes = []

    async def delayed_spawn(*args, **kwargs):
        child = await spawn(*args, **kwargs)
        processes.append(child)
        spawned.set()
        await release.wait()
        return child

    monkeypatch.setattr(asyncio, "create_subprocess_exec", delayed_spawn)
    async with asyncio.timeout(5):
        task = asyncio.create_task(
            run_cli(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                cwd=tmp_path,
                env={},
                limits=CliLimits(stop_grace_seconds=0.02),
            )
        )
        try:
            await spawned.wait()
            task.cancel()
            await asyncio.sleep(0)
            assert not task.done()
        finally:
            release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert processes[0].returncode is not None


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX process groups and file locks")
@pytest.mark.parametrize("stop", ["timeout", "overflow", "cancel"])
async def test_descendant_is_terminated_even_after_group_leader_exits(tmp_path, stop):
    import fcntl

    # The lock is released by the kernel on exit, including for an unreaped orphan.
    child = dedent("""
        import fcntl, os, signal, time
        from pathlib import Path

        lock = open('lock', 'wb')
        fcntl.flock(lock, fcntl.LOCK_EX)
        signal.signal(signal.SIGTERM, lambda *_: Path('term').touch())
        Path('ready').touch()
        while not Path('trigger').exists():
            time.sleep(.01)
        if os.environ['MODE'] == 'overflow':
            os.write(1, b'x' * 4096)
        time.sleep(30)
    """)
    parent = dedent("""
        import os, subprocess, sys
        from pathlib import Path

        assert os.getpgrp() == os.getpid()
        Path('leader').write_text(str(os.getpid()))
        subprocess.Popen([sys.executable, '-c', sys.argv[1]])
    """)
    task = asyncio.create_task(
        run_cli(
            [sys.executable, "-c", parent, child],
            cwd=tmp_path,
            env={"MODE": stop},
            limits=CliLimits(
                timeout_seconds=2 if stop == "timeout" else 10,
                max_stdout_bytes=128,
                stop_grace_seconds=0.15,
            ),
        )
    )
    try:
        async with asyncio.timeout(5):
            await _wait_for((tmp_path / "ready").exists)
            pid = int((tmp_path / "leader").read_text())
            await _wait_for(lambda: not _running(pid))
            (tmp_path / "trigger").touch()
            if stop == "cancel":
                task.cancel()
                await _wait_for((tmp_path / "term").exists)
                task.cancel()
            error = {
                "cancel": asyncio.CancelledError,
                "timeout": CliTimeoutError,
                "overflow": CliOutputLimitError,
            }[stop]
            with pytest.raises(error):
                await task
        assert (tmp_path / "term").exists()
        with (tmp_path / "lock").open("rb") as released:
            fcntl.flock(released, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)


async def _wait_for(ready: Callable[[], bool]) -> None:
    while not ready():  # noqa: ASYNC110 - observes state in another process.
        await asyncio.sleep(0.01)


def _running(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True
