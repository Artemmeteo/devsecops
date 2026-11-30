from .jobs import CheckKind, WorkerPool
from .profiles import AnalyzerProfile, ProfileStep

FOUNDATION_CODE = ProfileStep(
    step_key="code",
    analyzer_key="foundation.code",
    check_kind=CheckKind.sast,
    worker_pool=WorkerPool.code,
    target_kind="source_tree",
    requirement="required",
    timeout_seconds=30,
)
FOUNDATION_CONFIG = ProfileStep(
    step_key="config",
    analyzer_key="foundation.config",
    check_kind=CheckKind.misconfiguration,
    worker_pool=WorkerPool.config,
    target_kind="source_tree",
    requirement="required",
    timeout_seconds=30,
)
FOUNDATION_SMOKE = AnalyzerProfile(
    profile_id="foundation-smoke",
    profile_version=1,
    steps=(FOUNDATION_CODE, FOUNDATION_CONFIG),
)
