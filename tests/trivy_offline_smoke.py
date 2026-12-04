"""Run only in the config-worker-test image."""

import asyncio
import os
import socket
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from config_analyzer.ports import ConfigCliLimits

from agenticsec.bootstrap.trivy_worker import create_trivy_analyzer
from agenticsec.config import TrivyConfigSettings
from agenticsec.infrastructure.analyzers.cli import CliLimits, run_cli
from agenticsec.infrastructure.analyzers.trivy_config import TrivyCliRunner, TrivyRelease
from agenticsec.project_inputs.models import BlobRef, Manifest, SourceFileRef
from agenticsec.project_runs.planning import plan_run
from agenticsec.project_runs.trivy_profile import CONFIG_PILOT


class Snapshot:
    content = b"FROM alpine:3.22\nUSER root\nHEALTHCHECK CMD true\n"
    blob = BlobRef(sha256=sha256(content).hexdigest(), size=len(content))
    manifest = Manifest(project_id="smoke", files=(SourceFileRef(path="Dockerfile", blob=blob),))

    async def read_blob(self, ref: BlobRef) -> bytes:
        assert ref == self.blob
        return self.content


async def main() -> None:
    assert os.getuid() == os.getgid() == 10001
    config = TrivyConfigSettings(
        executable=os.environ["AGENTICSEC_TRIVY_CONFIG__EXECUTABLE"],
        staging_root=os.environ["AGENTICSEC_TRIVY_CONFIG__STAGING_ROOT"],
        sandbox_executable=os.environ["AGENTICSEC_TRIVY_CONFIG__SANDBOX_EXECUTABLE"],
    )
    probe = Path("/opt/network-probe")
    runner = TrivyCliRunner(
        TrivyRelease(binary_sha256=sha256(await asyncio.to_thread(probe.read_bytes)).hexdigest()),
        sandbox_executable=config.sandbox_executable,
    )
    with TemporaryDirectory(dir=config.staging_root) as directory, socket.socket() as server:
        tree, scratch = Path(directory) / "tree", Path(directory) / "scratch"
        tree.mkdir()
        scratch.mkdir()
        env = {"HOME": str(scratch / "home"), "TMPDIR": str(scratch / "tmp")}
        server.bind(("127.0.0.1", 0))
        server.listen()
        argv = (str(probe), str(server.getsockname()[1]))
        control = await run_cli(argv, cwd=tree, env=env, limits=CliLimits())
        assert control.exit_code == 0
        denied = await runner.run(argv, cwd=tree, env=env, limits=ConfigCliLimits())
        assert denied.exit_code == 42, denied.exit_code
        print("TCP control connected; fork/exec child received EPERM")
        scratch.rmdir()
        failure = await runner.run(argv, cwd=tree, env=env, limits=ConfigCliLimits())
        assert failure.exit_code == 125
    analyzer = await create_trivy_analyzer(config, startup_timeout=30)
    snapshot = Snapshot()
    (job,) = plan_run("smoke", uuid4(), snapshot.manifest, CONFIG_PILOT).jobs
    result = await analyzer.analyze(job, snapshot, attempt_id=uuid4(), result_id=uuid4())
    assert result.coverage.checked == result.coverage.expected == 1, result.coverage
    assert [item.rule_id for item in result.findings] == ["DS-0002"]
    print("Trivy checked Dockerfile and reported DS-0002")


if __name__ == "__main__":
    asyncio.run(main())
