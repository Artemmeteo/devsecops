from .jobs import CheckKind, RuleBundleRef, WorkerPool
from .profiles import AnalyzerProfile, ProfileStep

# These identities are part of persisted code-pilot v1 jobs.
SEMGREP_CE_VERSION = "1.187.0"
SEMGREP_RULES = RuleBundleRef(
    bundle_id="agenticsec-code",
    version="0.1.0",
    sha256="193d1776962a3668ebcdc78017dcd3634322dc1135b6dbdb8bbb6681d17d5855",
)
SEMGREP_STEP = ProfileStep(
    step_key="semgrep",
    analyzer_key=f"semgrep.ce.{SEMGREP_CE_VERSION}",
    check_kind=CheckKind.sast,
    worker_pool=WorkerPool.code,
    target_kind="source_tree",
    requirement="required",
    timeout_seconds=60,
    rules=SEMGREP_RULES,
)
CODE_PILOT = AnalyzerProfile(profile_id="code-pilot", profile_version=1, steps=(SEMGREP_STEP,))
