import subprocess
import sys

from secret_scanner.domain.models import (
    BackendIdentity,
    FileCoverage,
    ScanCoverage,
    ScanRequest,
    ScanResult,
)

from agenticsec.tools.secret_scan import scan_secrets


async def test_tool_preserves_partial_and_backend_evidence():
    request = ScanRequest.model_validate(
        {
            "request_id": "tool",
            "files": [{"path": "a", "content": "x"}, {"path": "b", "content": "y"}],
        }
    )
    expected = ScanResult(
        request_id="tool",
        status="partial",
        duration_ms=1,
        coverage=ScanCoverage(
            files=(
                FileCoverage(path="a", status="scanned"),
                FileCoverage(path="b", status="skipped", reason="resource_limit"),
            )
        ),
        warnings=("incomplete_scan",),
        backend=BackendIdentity(name="betterleaks", version="1.9.0", rules_version="native"),
    )

    class Client:
        async def scan(self, incoming):
            assert incoming is request
            return expected

    assert await scan_secrets(request, Client()) is expected


def test_agent_tool_import_is_lightweight():
    code = (
        "import sys; import agenticsec.tools.secret_scan; "
        "assert not set(sys.modules) & {'mlflow','catboost','torch','transformers','credsweeper'}"
    )
    subprocess.run([sys.executable, "-c", code], check=True)  # noqa: S603
