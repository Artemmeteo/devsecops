from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager, nullcontext
from functools import partial
from pathlib import Path

from code_analyzer.application.ports.scanning import CliLimits, CliResult
from code_analyzer.bundle import BundlePin, SemgrepRuleBundle
from code_analyzer.runtime_files import open_default_bundle_root
from code_analyzer.semgrep import SemgrepCliScanner

from agenticsec.infrastructure.analyzers import cli
from agenticsec.infrastructure.analyzers.semgrep import SemgrepAnalyzer
from agenticsec.infrastructure.analyzers.workspace import (
    WorkspaceLimits,
    run_workspace_io,
    temporary_workspace,
)
from agenticsec.project_runs.jobs import RuleBundleRef
from agenticsec.project_runs.models import AnalyzerKey
from agenticsec.project_runs.semgrep_profile import SEMGREP_CE_VERSION, SEMGREP_RULES, SEMGREP_STEP


class _CliRunner:
    async def run(
        self, argv: Sequence[str], *, cwd: Path, env: Mapping[str, str], limits: CliLimits
    ) -> CliResult:
        raw = await cli.run_cli(
            argv, cwd=cwd, env=env, limits=cli.CliLimits.model_validate(limits.model_dump())
        )
        return CliResult(raw.exit_code, raw.stdout, raw.stderr)


def _load_bundle(root: Path | None, pin: BundlePin, private_dir: Path) -> SemgrepRuleBundle:
    with open_default_bundle_root() if root is None else nullcontext(root) as source:
        return SemgrepRuleBundle.load(source, pin, private_dir)


@asynccontextmanager
async def open_semgrep_analyzer(
    *,
    cli_path: Path,
    staging_root: Path,
    bundle_root: Path | None = None,
    cli_limits: cli.CliLimits,
    workspace_limits: WorkspaceLimits,
    expected_rules: RuleBundleRef = SEMGREP_RULES,
    analyzer_key: AnalyzerKey = SEMGREP_STEP.analyzer_key,
) -> AsyncIterator[SemgrepAnalyzer]:
    if not cli_path.is_absolute():
        raise ValueError("cli_absolute_executable_required")
    staging_root = await run_workspace_io(staging_root.absolute)
    pin = BundlePin(
        bundle_id=expected_rules.bundle_id,
        version=expected_rules.version,
        sha256=expected_rules.sha256,
        semgrep_ce_version=SEMGREP_CE_VERSION,
    )
    async with temporary_workspace(staging_root) as private_dir:
        bundle = await run_workspace_io(partial(_load_bundle, bundle_root, pin, private_dir))
        scanner = SemgrepCliScanner(
            runner=_CliRunner(),
            cli_path=cli_path,
            bundle=bundle,
            cli_limits=CliLimits.model_validate(cli_limits.model_dump()),
        )
        await scanner.verify_version(private_dir)
        yield SemgrepAnalyzer(
            scanner=scanner,
            staging_root=staging_root,
            workspace_limits=workspace_limits,
            analyzer_key=analyzer_key,
            rules=expected_rules,
            languages=bundle.languages,
            semgrep_ce_version=bundle.ref.semgrep_ce_version,
        )
