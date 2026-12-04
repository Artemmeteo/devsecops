from .profiles import AnalyzerProfile
from .semgrep_profile import SEMGREP_STEP
from .supply_chain_profile import GRYPE_SBOM, TRIVY_IMAGE, TRIVY_LOCKFILES
from .trivy_profile import TRIVY_CONFIG

PROJECT_ANALYSIS = AnalyzerProfile(
    profile_id="project-analysis",
    profile_version=1,
    steps=(
        SEMGREP_STEP,
        TRIVY_CONFIG.model_copy(update={"requirement": "required"}),
        TRIVY_LOCKFILES.model_copy(update={"requirement": "required"}),
        GRYPE_SBOM.model_copy(update={"requirement": "required"}),
        TRIVY_IMAGE.model_copy(update={"requirement": "required"}),
    ),
)
