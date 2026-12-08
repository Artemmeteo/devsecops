"""Opt-in acceptance of the patched Betterleaks binary and native HTTP contract."""

import hashlib
import json
import os
import secrets
import shutil
import subprocess
from pathlib import Path
from uuid import uuid4

import pytest

from secret_scanner.presentation.http.dto import COVERAGE_HEADER, NATIVE_COVERAGE_V1

pytestmark = pytest.mark.skipif(
    os.getenv("SECRET_SCANNER_TEST_NATIVE_DOCKER") != "1", reason="requires native Docker stand"
)


def test_native_confirms_only_fully_read_text(tmp_path: Path) -> None:
    docker = shutil.which("docker")
    assert docker, "Docker Compose is required"
    override = tmp_path / "isolation.yml"
    override.write_text(
        "services:\n  betterleaks:\n    ports: !reset []\n    networks: !reset []\n"
        "    network_mode: none\n"
    )
    command = [
        docker,
        "compose",
        "--env-file",
        os.devnull,
        "-p",
        f"coverage-{uuid4().hex}",
        "-f",
        str(Path(__file__).resolve().parents[1] / "scanners/compose.yml"),
        "-f",
        str(override),
    ]
    env = {
        k: os.environ[k]
        for k in ("PATH", "HOME", "DOCKER_CONFIG", "DOCKER_HOST", "DOCKER_CONTEXT")
        if k in os.environ
    }
    env["SECRET_SCANNER_FINGERPRINT_KEY"] = secrets.token_hex(32)

    def compose(*args: str, payload: str | None = None) -> str:
        result = subprocess.run(  # noqa: S603 - fixed commands in a dedicated Compose project.
            [*command, *args],
            env=env,
            input=payload,
            text=True,
            capture_output=True,
            timeout=600,
        )
        if result.returncode:
            pytest.fail(f"native Compose {args[0]} failed", pytrace=False)
        return result.stdout

    try:
        compose("up", "--build", "--wait", "--wait-timeout", "90", "betterleaks")
        payload = json.dumps(
            {
                "request_id": "coverage",
                "files": [
                    {"path": "clean.txt", "content": "ordinary text without credentials"},
                    {
                        "path": "test.env",
                        "content": "TOKEN=ghp_"
                        + hashlib.sha256(b"native-coverage-fixture").hexdigest()[:36],
                    },
                    # Identified as an archive by the engine; archive depth is zero.
                    {"path": "unread.zip", "content": "synthetic archive fixture"},
                ],
            }
        )
        probe = (
            "import json,sys,urllib.request as u;"
            "r=u.urlopen(u.Request('http://127.0.0.1:8012/scan',data=sys.stdin.buffer.read(),"
            "headers={'Content-Type':'application/json'}),timeout=30);"
            f"print(json.dumps([r.headers.get({COVERAGE_HEADER!r}),json.load(r)]))"
        )
        header, result = json.loads(
            compose("exec", "-T", "betterleaks", "python", "-c", probe, payload=payload)
        )
        assert header == NATIVE_COVERAGE_V1 and result["status"] == "partial"
        assert [(f["path"], f["status"], f["reason"]) for f in result["coverage"]["files"]] == [
            ("clean.txt", "scanned", None),
            ("test.env", "scanned", None),
            ("unread.zip", "failed", "backend_error"),
        ]
        assert {f["path"] for f in result["findings"]} == {"test.env"}
    finally:
        compose("down", "--volumes", "--rmi", "local")
