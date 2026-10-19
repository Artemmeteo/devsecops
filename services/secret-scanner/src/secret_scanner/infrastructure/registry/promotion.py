import secrets
import tempfile
from pathlib import Path
from typing import Literal, NotRequired, TypedDict

from pydantic import Field, SecretStr, TypeAdapter

from secret_scanner.domain.base import Identifier, ValueModel
from secret_scanner.domain.models import ScanRequest, SourceFile
from secret_scanner.infrastructure.data.snapshot import sha
from secret_scanner.infrastructure.ml.b0 import build_backend
from secret_scanner.infrastructure.ml.bundles import HybridScorer, load, verify
from secret_scanner.infrastructure.ml.evaluation import PROTOCOL
from secret_scanner.infrastructure.registry.mlflow import (
    MlflowModelLoader,
    MlflowModelRegistry,
    validate_tracking_uri,
)

FAMILY = "agenticsec-secret-detector"


class SmokeResult(TypedDict):
    variant: Literal["B0", "E0", "E1"] | None
    training_run_id: str
    bundle_sha256: str
    smoke: str
    threshold: float
    class_order: list[str]


class RegisteredVersion(TypedDict):
    name: str
    version: str
    variant: Literal["B0", "E0", "E1"] | None
    run_id: str


class LoadedVersion(SmokeResult):
    name: str
    version: str
    directory: str


class PromotionAudit(TypedDict):
    target_version: str
    previous_version: str | None
    reason: Literal["validation_quality", "resource_preference", "rollback"]
    criteria: dict[str, float]
    validation_run_id: str
    manifest_sha256: str
    smoke: str
    audit_run_id: NotRequired[str]


class PromotionCriteria(ValueModel):
    min_validation_f2: float = Field(default=0.65, ge=0, le=1)
    max_peak_rss_mib: float = Field(default=4000, gt=0)
    max_e2e_seconds: float = Field(default=7200, gt=0)


def smoke(directory: Path) -> SmokeResult:
    scorer, manifest = load(directory)
    request = ScanRequest(
        request_id="registry-smoke",
        files=(
            SourceFile(
                path="fixture.env",
                content=SecretStr('password="synthetic-safe-Registry-check-12345"'),
            ),
        ),
    )
    result = build_backend(scorer, SecretStr(secrets.token_hex(32))).scan(request)
    if result.status != "completed" or any(
        f.score is not None and not 0 <= f.score <= 1 for f in result.findings
    ):
        raise ValueError("registry_smoke_failed")
    if isinstance(scorer, HybridScorer):
        scorer.encoder.close()
    return {
        "variant": manifest.variant,
        "training_run_id": manifest.provenance.training_run_id,
        "bundle_sha256": sha(directory / "manifest.json"),
        "smoke": "passed",
        "threshold": manifest.thresholds.secret_min,
        "class_order": ["non_secret", "credential"],
    }


def register(
    tracking: str, bundle: Path, validation_run: str, name: str = FAMILY
) -> RegisteredVersion:
    from mlflow import MlflowClient

    TypeAdapter(Identifier).validate_python(name)
    manifest = verify(bundle)
    smoke(bundle)
    client = MlflowClient(tracking_uri=validate_tracking_uri(tracking), registry_uri=tracking)
    run_id = manifest.provenance.training_run_id
    migrated = (bundle / "binary-migration.json").is_file()
    artifact = "bundle-binary-v3" if migrated else "bundle"
    existing = client.list_artifacts(run_id, artifact)
    if existing:
        with tempfile.TemporaryDirectory() as temp:
            remote = Path(client.download_artifacts(run_id, artifact + "/manifest.json", temp))
            if sha(remote) != sha(bundle / "manifest.json"):
                raise ValueError("immutable_model_artifact_conflict")
    else:
        client.log_artifacts(run_id, str(bundle), artifact)
    try:
        client.get_registered_model(name)
    except Exception:  # noqa: BLE001
        client.create_registered_model(
            name,
            description="Binary credential detector family: B0, E0 CodeBERT, E1 "
            "CodeT5 fallback. External scanners excluded.",
        )
    versions = client.search_model_versions(f"name='{name}'")
    if any(v.run_id == run_id and v.tags.get("variant") == manifest.variant for v in versions):
        raise ValueError("duplicate_training_version")
    version = client.create_model_version(
        name,
        source=f"runs:/{run_id}/{artifact}",
        run_id=run_id,
        tags={
            "variant": manifest.variant,
            "label_schema": "binary-credential-v1",
            "validation_run_id": validation_run,
            "manifest_sha256": sha(bundle / "manifest.json"),
            "snapshot_sha256": manifest.provenance.dataset_fingerprints[0],
        },
        description=f"{manifest.variant}; actual training run {run_id}; binary "
        "non_secret=0, credential=1; native complete bundle. "
        + (
            "Reused stage-2 binary weights; label-only migration, no retraining."
            if migrated
            else "Binary CatBoost training."
            if manifest.variant == "B0"
            else "Frozen encoder; grouped OOF CatBoost fusion."
        ),
    )
    return {
        "name": name,
        "version": str(version.version),
        "variant": manifest.variant,
        "run_id": run_id,
    }


def load_version(tracking: str, name: str, version: str, destination: Path) -> LoadedVersion:
    resolved = MlflowModelRegistry(tracking).resolve(name, version=version)
    bundle = MlflowModelLoader(tracking).download(resolved, destination)
    return {
        **smoke(bundle.directory),
        "name": name,
        "version": version,
        "directory": str(bundle.directory),
    }


def promote(
    tracking: str,
    name: str,
    version: str,
    criteria: PromotionCriteria,
    reason: Literal["validation_quality", "resource_preference", "rollback"],
) -> PromotionAudit:
    TypeAdapter(Identifier).validate_python(name)
    if not version.isascii() or not version.isdecimal() or int(version) < 1:
        raise ValueError("explicit_numeric_version_required")
    from mlflow import MlflowClient

    client = MlflowClient(tracking_uri=validate_tracking_uri(tracking), registry_uri=tracking)
    record = client.get_model_version(name, version)
    if record.status != "READY":
        raise ValueError("target_not_ready")
    validation = client.get_run(record.tags["validation_run_id"])
    p = validation.data.params
    metrics = validation.data.metrics
    if (
        p.get("split") != "validation"
        or p.get("test_evaluated", "").lower() != "false"
        or p.get("training_run_id") != record.run_id
        or p.get("snapshot_sha256") != record.tags["snapshot_sha256"]
        or p.get("bundle_sha256") != record.tags["manifest_sha256"]
        or p.get("evaluator") != PROTOCOL["version"]
        or p.get("bypass_enabled", "").lower() != "true"
    ):
        raise ValueError("promotion_validation_provenance")
    if (
        metrics["e2e_f2"] < criteria.min_validation_f2
        or metrics["e2e_peak_rss_mib"] > criteria.max_peak_rss_mib
        or metrics["e2e_runtime_seconds"] > criteria.max_e2e_seconds
    ):
        raise ValueError("promotion_metric_criteria_failed")
    with tempfile.TemporaryDirectory(prefix="registry-smoke-") as temp:
        loaded = load_version(tracking, name, version, Path(temp))
    if loaded["bundle_sha256"] != record.tags["manifest_sha256"] or str(
        loaded["threshold"]
    ) != p.get("threshold"):
        raise ValueError("promotion_bundle_digest")
    current = client.get_registered_model(name).aliases.get("champion")
    audit: PromotionAudit = {
        "target_version": version,
        "previous_version": current,
        "reason": reason,
        "criteria": criteria.model_dump(),
        "validation_run_id": validation.info.run_id,
        "manifest_sha256": loaded["bundle_sha256"],
        "smoke": "passed",
    }
    import mlflow

    mlflow.set_tracking_uri(tracking)
    mlflow.set_experiment("AgenticSec / Secret Detection")
    with mlflow.start_run(run_name="model-promotion-" + version) as run:
        mlflow.set_tags({"run_kind": "promotion", "family": name, "target_version": version})
        mlflow.log_dict(dict(audit), "promotion/audit.json")
        if client.get_registered_model(name).aliases.get("champion") != current:
            raise ValueError("concurrent_promotion")
        client.set_registered_model_alias(name, "champion", version)
        if str(client.get_model_version_by_alias(name, "champion").version) != version:
            raise ValueError("promotion_alias_verification")
        audit["audit_run_id"] = run.info.run_id
    return audit
