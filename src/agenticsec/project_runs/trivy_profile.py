from .jobs import CheckKind, WorkerPool
from .profiles import AnalyzerProfile, ProfileStep

TRIVY_VERSION = "0.77.0"
TRIVY_CONFIG_KEY = f"trivy.config.v{TRIVY_VERSION}.embedded.v1"

TRIVY_CONFIG = ProfileStep(
    step_key="trivy-config",
    analyzer_key=TRIVY_CONFIG_KEY,
    check_kind=CheckKind.misconfiguration,
    worker_pool=WorkerPool.config,
    target_kind="source_tree",
    requirement="optional",
    timeout_seconds=60,
)

CONFIG_PILOT = AnalyzerProfile(profile_id="config-pilot", profile_version=1, steps=(TRIVY_CONFIG,))
