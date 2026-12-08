from .jobs import CheckKind, WorkerPool
from .profiles import AnalyzerProfile, ProfileStep
from .semgrep_profile import SEMGREP_STEP
from .supply_chain_profile import GRYPE_SBOM, TRIVY_IMAGE, TRIVY_LOCKFILES
from .trivy_profile import TRIVY_CONFIG

BETTERLEAKS_VERSION = "1.9.0"
BETTERLEAKS_RULES_VERSION = "native-1.9.0"

BETTERLEAKS_STEP = ProfileStep(
    step_key="betterleaks",
    # The adapter key is stable across engine versions, which are recorded in provenance.
    analyzer_key="secret.betterleaks.v1",
    check_kind=CheckKind.secrets,
    worker_pool=WorkerPool.secret,
    target_kind="source_tree",
    requirement="required",
    timeout_seconds=300,  # Total step deadline across all batches.
)

PROJECT_PILOT = AnalyzerProfile(
    profile_id="project-pilot",
    profile_version=1,
    steps=(
        SEMGREP_STEP,
        TRIVY_CONFIG.model_copy(update={"requirement": "required"}),
        TRIVY_LOCKFILES.model_copy(update={"requirement": "required"}),
        GRYPE_SBOM.model_copy(update={"requirement": "required"}),
        TRIVY_IMAGE.model_copy(update={"requirement": "required"}),
        BETTERLEAKS_STEP,
    ),
)
