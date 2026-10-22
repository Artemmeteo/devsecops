import argparse
import base64
import json
import os
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

COMPOSE = ["docker", "compose", "-f", str(Path(__file__).parents[1] / "compose.tasks.yml")]


def management(path: str) -> dict:
    token = base64.b64encode(
        f"scanner:{os.environ['SECRET_SCANNER_TASKS_RABBIT_PASSWORD']}".encode()
    ).decode()
    request = urllib.request.Request(
        "http://127.0.0.1:15672/api/" + path, headers={"Authorization": "Basic " + token}
    )
    with urllib.request.urlopen(request, timeout=5) as response:  # noqa: S310
        return json.loads(response.read())


def task_seconds() -> float:
    query = (
        "SELECT coalesce(avg(extract(epoch FROM finished_at - started_at)), 0) "
        "FROM scan_tasks WHERE finished_at > now() - interval '10 minutes'"
    )
    output = subprocess.check_output(
        [*COMPOSE, "exec", "-T", "tasks-db", "psql", "-U", "tasks", "-tAc", query], text=True
    )
    return float(output.strip())


def main() -> None:
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--label", required=True)
    parser.add_argument("--tasks", type=int, default=400)
    parser.add_argument("--queue", default="scan.tasks")
    parser.add_argument("--unbounded", action="store_true")
    args = parser.parse_args()
    env = [
        "-e",
        f"SECRET_SCANNER_TASKS_QUEUE={args.queue}",
        "-e",
        f"SECRET_SCANNER_TASKS_BOUNDED_QUEUE={str(not args.unbounded).lower()}",
    ]
    script = (
        f"python -m secret_scanner.tasks.source --input /tmp/batch.jsonl --generate {args.tasks}"
        " && python -m secret_scanner.tasks.source --input /tmp/batch.jsonl"
    )
    samples = []
    done = threading.Event()

    def sample() -> None:
        started = time.monotonic()
        while not done.is_set():
            queue = management("queues/%2F/" + args.queue.replace(".", "%2E"))
            node = management("nodes")[0]
            samples.append(
                {
                    "t": round(time.monotonic() - started, 1),
                    "depth": queue.get("messages", 0),
                    "consumers": queue.get("consumers", 0),
                    "rabbit_mem_mib": round(node["mem_used"] / 1048576, 1),
                }
            )
            time.sleep(1)

    sampler = threading.Thread(target=sample, daemon=True)
    sampler.start()
    command = [*COMPOSE, "run", "--rm", "--no-deps", "-T", *env, "--entrypoint", "sh"]
    source = subprocess.run(
        [*command, "worker", "-c", script], capture_output=True, text=True, check=True
    )
    done.set()
    lines = [json.loads(line) for line in source.stdout.splitlines() if line.startswith("{")]
    summary = lines[-1]["summary"]
    rates = [line["rate"] for line in lines if "rate" in line]
    result = {
        "label": args.label,
        "tasks": args.tasks,
        "bounded": not args.unbounded,
        "source_rate_per_s": round(summary["rate"], 2),
        "source_rate_series": rates,
        "rejected_publishes": summary["rejected"],
        "source_peak_rss_mib": round(summary["peak_rss_mib"], 1),
        "max_queue_depth": max(s["depth"] for s in samples),
        "max_rabbit_mem_mib": max(s["rabbit_mem_mib"] for s in samples),
        "consumers": max(s["consumers"] for s in samples),
        "mean_task_seconds": round(task_seconds(), 3),
        "depth_series": [s["depth"] for s in samples],
    }
    print(json.dumps(result))


if __name__ == "__main__":
    main()
