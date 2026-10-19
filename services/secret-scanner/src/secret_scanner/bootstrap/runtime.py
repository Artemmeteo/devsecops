import logging
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING

from pydantic import SecretStr

from secret_scanner.application.ports.scanning import ScannerBackend
from secret_scanner.application.use_cases.scan import ScanService
from secret_scanner.bootstrap.settings import Settings, external_backend, resolve_device
from secret_scanner.domain.models import BackendIdentity, ScanRequest, SourceFile

if TYPE_CHECKING:
    from secret_scanner.application.ports.registry import DownloadedBundle
    from secret_scanner.domain.bundle import BundleManifest
    from secret_scanner.infrastructure.ml.bundles import Scorer

logger = logging.getLogger("uvicorn.error")


@dataclass
class Runtime:
    backend: ScannerBackend
    identity: BackendIdentity
    variant: str | None = None
    close: Callable[[], None] = lambda: None


def load_runtime(settings: Settings) -> Runtime:
    if settings.backend != "custom":
        external = external_backend(settings)
        try:
            identity = external.ready()
        except Exception:  # noqa: BLE001
            external.close()
            raise RuntimeError("scanner_backend_startup_failed") from None
        return Runtime(external, identity, close=external.close)

    from secret_scanner.infrastructure.ml.b0 import build_backend
    from secret_scanner.infrastructure.ml.bundles import HybridScorer, load
    from secret_scanner.infrastructure.registry.mlflow import (
        MlflowModelLoader,
        MlflowModelRegistry,
        use_artifact_proxy,
    )

    if (
        settings.fingerprint_key is None
        or len(settings.fingerprint_key.get_secret_value().encode()) < 32
    ):
        raise RuntimeError("fingerprint_key_required")
    use_artifact_proxy()
    key = settings.fingerprint_key
    directory = TemporaryDirectory(prefix="secret-scanner-model-")

    def champion() -> tuple[DownloadedBundle, Scorer, BundleManifest]:
        pinned = MlflowModelRegistry(settings.mlflow_tracking_uri).resolve(
            settings.model_name, alias="champion"
        )
        downloaded = MlflowModelLoader(settings.mlflow_tracking_uri).download(
            pinned, Path(directory.name)
        )
        device = (
            "cpu"
            if downloaded.manifest.variant == "B0"
            else resolve_device(settings.device, in_container=settings.in_container)
        )
        scorer, manifest = load(downloaded.directory, device=device)
        return downloaded, scorer, manifest

    def warm_up(
        downloaded: DownloadedBundle, scorer: Scorer, manifest: BundleManifest
    ) -> tuple[ScannerBackend, BackendIdentity]:
        identity = BackendIdentity(
            name="custom",
            version="binary-3.1",
            model=downloaded.identity,
            rules_version=manifest.rules_version,
            bundle_sha256=downloaded.identity.bundle_sha256,
            training_run_id=downloaded.identity.run_id,
        )
        backend = build_backend(
            scorer,
            key,
            identity=identity,
            key_id=settings.fingerprint_key_id,
            max_candidates_per_file=settings.max_candidates_per_file,
            max_candidates=settings.max_candidates,
        )
        warmup = ScanService(backend).execute(
            ScanRequest(
                request_id="startup-warmup",
                files=(
                    SourceFile(
                        path="warmup.env", content=SecretStr('password="SyntheticWarmupValue42"')
                    ),
                ),
            )
        )
        if warmup.status != "completed":
            raise RuntimeError("warmup_failed")
        return backend, identity

    try:
        downloaded, scorer, manifest = champion()
    except Exception:  # noqa: BLE001
        directory.cleanup()
        raise RuntimeError("custom_backend_champion_unavailable_or_incompatible") from None
    if isinstance(scorer, HybridScorer):
        scorer.encoder.batch_size = settings.max_batch_size
    try:
        backend, identity = warm_up(downloaded, scorer, manifest)
    except Exception:  # noqa: BLE001
        if isinstance(scorer, HybridScorer):
            scorer.encoder.close()
        directory.cleanup()
        raise RuntimeError("custom_backend_champion_unavailable_or_incompatible") from None

    def close() -> None:
        if isinstance(scorer, HybridScorer):
            scorer.encoder.close()
        directory.cleanup()

    logger.info(
        "model_loaded name=%s version=%s variant=%s run_id=%s",
        downloaded.identity.name,
        downloaded.identity.version,
        manifest.variant,
        downloaded.identity.run_id,
    )
    return Runtime(backend, identity, manifest.variant, close)
