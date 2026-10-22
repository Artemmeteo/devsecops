import argparse
import asyncio
import json
import time
from collections.abc import Iterator
from pathlib import Path
from uuid import uuid4

from faststream.rabbit import RabbitBroker

from secret_scanner.tasks.settings import TaskSettings
from secret_scanner.tasks.topology import (
    TaskMessage,
    dead_letter_queue,
    publish_confirmed,
    task_queue,
)

MIN_BACKOFF = 0.05
MAX_BACKOFF = 2.0


def batch_lines(path: Path) -> Iterator[str]:
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            if line.strip():
                yield line.strip()


def write_batch(path: Path, count: int) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        for index in range(count):
            files = [
                {
                    "path": f"app/settings_{index}.py",
                    "content": f'DB_PASSWORD = "Synth{index:06d}Pass!"\n',
                },
                {"path": f"docs/readme_{index}.md", "content": "Nothing secret here.\n"},
            ]
            stream.write(json.dumps({"request_id": f"batch-{index}", "files": files}) + "\n")


async def publish_batch(
    broker: RabbitBroker, settings: TaskSettings, lines: Iterator[str], report_every: float = 1.0
) -> dict[str, float]:
    started = last_report = time.monotonic()
    published = rejected = window = 0
    backoff = MIN_BACKOFF
    for line in lines:
        message = TaskMessage(task_id=uuid4(), body=line)
        while not await publish_confirmed(broker, settings.queue, message):
            rejected += 1
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, MAX_BACKOFF)
        published += 1
        window += 1
        backoff = MIN_BACKOFF
        now = time.monotonic()
        if now - last_report >= report_every:
            print(
                json.dumps(
                    {
                        "elapsed": round(now - started, 1),
                        "published": published,
                        "rejected": rejected,
                        "rate": round(window / (now - last_report), 2),
                    }
                ),
                flush=True,
            )
            last_report, window = now, 0
    elapsed = time.monotonic() - started
    return {
        "published": published,
        "rejected": rejected,
        "seconds": elapsed,
        "rate": published / elapsed,
    }


async def run(path: Path) -> dict[str, float]:
    settings = TaskSettings()
    broker = RabbitBroker(settings.rabbit_url.get_secret_value())
    await broker.connect()
    await broker.declare_queue(dead_letter_queue(settings))
    await broker.declare_queue(task_queue(settings))
    try:
        summary = await publish_batch(broker, settings, batch_lines(path))
    finally:
        await broker.stop()
    import resource

    summary["peak_rss_mib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(prog="scan-task-source", allow_abbrev=False)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--generate", type=int)
    args = parser.parse_args()
    if args.generate:
        write_batch(args.input, args.generate)
        return
    print(json.dumps({"summary": asyncio.run(run(args.input))}), flush=True)


if __name__ == "__main__":
    main()
