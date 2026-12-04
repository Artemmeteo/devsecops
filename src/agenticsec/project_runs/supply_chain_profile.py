from .jobs import CheckKind, WorkerPool
from .profiles import AnalyzerProfile, ProfileStep

TRIVY_LOCKFILES = ProfileStep(
    step_key="lockfiles",
    analyzer_key="trivy-lockfiles",
    check_kind=CheckKind.vulnerabilities,
    worker_pool=WorkerPool.dependencies,
    target_kind="source_tree",
    requirement="optional",
    timeout_seconds=120,
)
GRYPE_SBOM = ProfileStep(
    step_key="submitted-sbom",
    analyzer_key="grype-sbom",
    check_kind=CheckKind.vulnerabilities,
    worker_pool=WorkerPool.dependencies,
    target_kind="sbom",
    requirement="optional",
    timeout_seconds=120,
)
TRIVY_IMAGE = ProfileStep(
    step_key="oci-image",
    analyzer_key="trivy-image",
    check_kind=CheckKind.vulnerabilities,
    worker_pool=WorkerPool.image,
    target_kind="oci_image",
    requirement="optional",
    timeout_seconds=300,
)
SUPPLY_CHAIN_PILOT = AnalyzerProfile(
    profile_id="supply-chain-pilot",
    profile_version=1,
    steps=(TRIVY_LOCKFILES, GRYPE_SBOM, TRIVY_IMAGE),
)
