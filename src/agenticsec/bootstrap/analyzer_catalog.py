import asyncio
from collections.abc import AsyncIterator, Callable, Iterable, Mapping, Set
from contextlib import AbstractAsyncContextManager, AsyncExitStack, asynccontextmanager, nullcontext
from dataclasses import dataclass
from functools import partial

from pydantic import ValidationError

from agenticsec.application.ports.project_scan import Analyzer
from agenticsec.config import (
    BetterleaksSettings,
    SemgrepSettings,
    Settings,
    SupplyChainDependenciesSettings,
    SupplyChainImageSettings,
    TrivyConfigSettings,
)
from agenticsec.project_runs.foundation_profile import FOUNDATION_CODE, FOUNDATION_CONFIG
from agenticsec.project_runs.jobs import CheckKind, RuleBundleRef, WorkerPool
from agenticsec.project_runs.models import AnalyzerKey
from agenticsec.project_runs.profiles import AnalyzerProfile, TargetKind
from agenticsec.project_runs.project_pilot_profile import BETTERLEAKS_STEP
from agenticsec.project_runs.semgrep_profile import SEMGREP_RULES, SEMGREP_STEP
from agenticsec.project_runs.supply_chain_profile import (
    GRYPE_SBOM,
    SUPPLY_CHAIN_PILOT,
    TRIVY_IMAGE,
    TRIVY_LOCKFILES,
)
from agenticsec.project_runs.trivy_profile import TRIVY_CONFIG
from agenticsec.tools.foundation_scan import FoundationCodeAnalyzer, FoundationConfigAnalyzer

type PoolAdapters = Mapping[AnalyzerKey, Analyzer]
type PoolFactory = Callable[[], AbstractAsyncContextManager[PoolAdapters]]


@dataclass(frozen=True, kw_only=True)
class AnalyzerRegistration:
    worker_pool: WorkerPool
    analyzer_key: AnalyzerKey
    check_kind: CheckKind
    target_kinds: frozenset[TargetKind]
    rules: RuleBundleRef | None = None
    factory: Callable[[], AbstractAsyncContextManager[Analyzer]] | None = None


class AnalyzerCatalogError(ValueError):
    """An enabled profile or requested worker pool has an invalid configuration."""


class AnalyzerCatalog:
    def __init__(
        self,
        registrations: Iterable[AnalyzerRegistration],
        *,
        pool_factories: Mapping[WorkerPool, PoolFactory] | None = None,
    ) -> None:
        self._pool_factories = dict(pool_factories or {})
        self._pools: dict[WorkerPool, dict[AnalyzerKey, AnalyzerRegistration]] = {}
        for registration in registrations:
            if (
                registration.factory is not None
                and registration.worker_pool in self._pool_factories
            ):
                raise AnalyzerCatalogError(
                    f"Conflicting factories for pool '{registration.worker_pool}'."
                )
            pool = self._pools.setdefault(registration.worker_pool, {})
            if registration.analyzer_key in pool:
                raise AnalyzerCatalogError(
                    f"Duplicate analyzer '{registration.analyzer_key}' in pool "
                    f"'{registration.worker_pool}'."
                )
            pool[registration.analyzer_key] = registration

    def validate_profiles(
        self,
        profiles: Iterable[AnalyzerProfile],
        routed_pools: Set[WorkerPool],
        pool_limits: Mapping[WorkerPool, int],
    ) -> None:
        seen: set[tuple[str, int]] = set()
        for profile in profiles:
            identity = (profile.profile_id, profile.profile_version)
            if identity in seen:
                raise AnalyzerCatalogError(
                    f"Duplicate profile '{profile.profile_id}' version {profile.profile_version}."
                )
            seen.add(identity)
            for step in profile.steps:
                pool = step.worker_pool
                if pool not in routed_pools:
                    raise AnalyzerCatalogError(f"No route for worker pool '{pool}'.")
                if pool_limits.get(pool, 0) <= 0:
                    raise AnalyzerCatalogError(f"No capacity for worker pool '{pool}'.")
                registration = self._pools.get(pool, {}).get(step.analyzer_key)
                if registration is None:
                    raise AnalyzerCatalogError(
                        f"Unknown analyzer '{step.analyzer_key}' in pool '{pool}'."
                    )
                if step.check_kind != registration.check_kind:
                    raise AnalyzerCatalogError(
                        f"'{step.analyzer_key}' does not support check '{step.check_kind}'."
                    )
                if step.target_kind not in registration.target_kinds:
                    raise AnalyzerCatalogError(
                        f"'{step.analyzer_key}' does not support target '{step.target_kind}'."
                    )
                if step.rules != registration.rules:
                    raise AnalyzerCatalogError(f"Rule bundle mismatch for '{step.analyzer_key}'.")

    @asynccontextmanager
    async def open_pool(
        self, pool: WorkerPool, *, required_keys: Set[AnalyzerKey] = frozenset()
    ) -> AsyncIterator[dict[AnalyzerKey, Analyzer]]:
        registrations = self._pools.get(pool, {})
        pool_factory = self._pool_factories.get(pool)
        async with AsyncExitStack() as stack:
            if pool_factory is not None:
                opened = await stack.enter_async_context(pool_factory())
                if opened.keys() != registrations.keys():
                    raise AnalyzerCatalogError(
                        f"Invalid analyzer adapters for worker pool '{pool}'."
                    )
                adapters = dict(opened)
            else:
                adapters = {
                    key: await stack.enter_async_context(registration.factory())
                    for key, registration in registrations.items()
                    if registration.factory is not None
                }
            missing = required_keys - adapters.keys()
            if missing:
                names = ", ".join(sorted(missing))
                raise AnalyzerCatalogError(
                    f"Missing required adapters for worker pool '{pool}': {names}."
                )
            if not adapters:
                raise AnalyzerCatalogError(
                    f"No analyzer adapter is configured for Project Scan worker pool '{pool}'."
                )
            yield adapters


def _semgrep_factory(settings: SemgrepSettings) -> AbstractAsyncContextManager[Analyzer]:
    try:
        from agenticsec.bootstrap.semgrep_worker import open_semgrep_analyzer
    except ModuleNotFoundError as exc:
        missing = exc.name or ""
        if missing != "code_analyzer" and not missing.startswith("code_analyzer."):
            raise
        raise AnalyzerCatalogError("The code worker requires the code-scan extra.") from None

    return open_semgrep_analyzer(
        cli_path=settings.cli_path,
        staging_root=settings.staging_root,
        bundle_root=settings.bundle_root,
        cli_limits=settings.cli_limits,
        workspace_limits=settings.workspace_limits,
        expected_rules=SEMGREP_RULES,
        analyzer_key=SEMGREP_STEP.analyzer_key,
    )


@asynccontextmanager
async def _open_betterleaks(
    config: BetterleaksSettings, startup_timeout: float
) -> AsyncIterator[Analyzer]:
    try:
        from agenticsec.bootstrap.betterleaks_worker import (
            BetterleaksStartupError,
            open_betterleaks_analyzer,
        )
    except ModuleNotFoundError as exc:
        if exc.name != "secret_scanner":
            raise
        raise AnalyzerCatalogError("The secret worker requires the secret-scan extra.") from None

    async with AsyncExitStack() as stack:
        try:
            analyzer = await stack.enter_async_context(
                open_betterleaks_analyzer(config, startup_timeout)
            )
        except BetterleaksStartupError as exc:
            raise AnalyzerCatalogError(str(exc)) from exc
        yield analyzer


@asynccontextmanager
async def _open_trivy(
    config: TrivyConfigSettings, startup_timeout: float
) -> AsyncIterator[Analyzer]:
    try:
        from agenticsec.bootstrap.trivy_worker import TrivyStartupError, create_trivy_analyzer
    except ModuleNotFoundError as exc:
        if exc.name != "config_analyzer":
            raise
        raise AnalyzerCatalogError("The config worker requires the config-scan extra.") from None

    try:
        analyzer = await create_trivy_analyzer(config, startup_timeout=startup_timeout)
    except TrivyStartupError as exc:
        raise AnalyzerCatalogError(str(exc)) from exc
    yield analyzer


@asynccontextmanager
async def _open_supply_chain_pool(
    config: SupplyChainDependenciesSettings | SupplyChainImageSettings, startup_timeout: float
) -> AsyncIterator[PoolAdapters]:
    try:
        from supply_chain_analyzer.registry import RegistryGrant

        from agenticsec.bootstrap.supply_chain_worker import (
            ReadinessError,
            WorkerSettings,
            prepare_dependencies_worker,
            prepare_image_worker,
        )
    except ModuleNotFoundError as exc:
        if exc.name != "supply_chain_analyzer":
            raise
        raise AnalyzerCatalogError("supply_chain_extra_required") from None

    adapters: PoolAdapters
    try:
        runtime = WorkerSettings.model_validate(config.runtime.model_dump())
        async with asyncio.timeout(startup_timeout):
            if isinstance(config, SupplyChainDependenciesSettings):
                lockfiles, sbom = await prepare_dependencies_worker(
                    runtime, config.workspace_limits
                )
                adapters = {TRIVY_LOCKFILES.analyzer_key: lockfiles, GRYPE_SBOM.analyzer_key: sbom}
            else:
                grants = tuple(
                    RegistryGrant.model_validate(grant.model_dump())
                    for grant in config.registry_grants
                )
                image = await prepare_image_worker(
                    runtime, config.authfile, grants, transfer_limits=config.transfer_limits
                )
                adapters = {TRIVY_IMAGE.analyzer_key: image}
    except ReadinessError as exc:
        error = str(exc)
    except TimeoutError:
        error = "supply_chain_startup_timeout"
    except OSError, ValidationError:
        error = "supply_chain_runtime_unavailable"
    else:
        yield adapters
        return
    raise AnalyzerCatalogError(error)


def build_analyzer_catalog(settings: Settings) -> AnalyzerCatalog:
    timeout = settings.project_pipeline.startup_timeout_seconds
    pool_factories: dict[WorkerPool, PoolFactory] = {}
    if settings.supply_chain_dependencies is not None:
        pool_factories[WorkerPool.dependencies] = partial(
            _open_supply_chain_pool, settings.supply_chain_dependencies, timeout
        )
    if settings.supply_chain_image is not None:
        pool_factories[WorkerPool.image] = partial(
            _open_supply_chain_pool, settings.supply_chain_image, timeout
        )

    return AnalyzerCatalog(
        (
            AnalyzerRegistration(
                worker_pool=FOUNDATION_CODE.worker_pool,
                analyzer_key=FOUNDATION_CODE.analyzer_key,
                check_kind=CheckKind.sast,
                target_kinds=frozenset({"source_tree"}),
                factory=lambda: nullcontext(FoundationCodeAnalyzer()),
            ),
            AnalyzerRegistration(
                worker_pool=FOUNDATION_CONFIG.worker_pool,
                analyzer_key=FOUNDATION_CONFIG.analyzer_key,
                check_kind=CheckKind.misconfiguration,
                target_kinds=frozenset({"source_tree"}),
                factory=lambda: nullcontext(FoundationConfigAnalyzer()),
            ),
            AnalyzerRegistration(
                worker_pool=SEMGREP_STEP.worker_pool,
                analyzer_key=SEMGREP_STEP.analyzer_key,
                check_kind=SEMGREP_STEP.check_kind,
                target_kinds=frozenset({SEMGREP_STEP.target_kind}),
                rules=SEMGREP_RULES,
                factory=(
                    partial(_semgrep_factory, settings.semgrep)
                    if settings.semgrep is not None
                    else None
                ),
            ),
            AnalyzerRegistration(
                worker_pool=TRIVY_CONFIG.worker_pool,
                analyzer_key=TRIVY_CONFIG.analyzer_key,
                check_kind=TRIVY_CONFIG.check_kind,
                target_kinds=frozenset({TRIVY_CONFIG.target_kind}),
                factory=(
                    partial(
                        _open_trivy,
                        settings.trivy_config,
                        settings.project_pipeline.startup_timeout_seconds,
                    )
                    if settings.trivy_config is not None
                    else None
                ),
            ),
            AnalyzerRegistration(
                worker_pool=BETTERLEAKS_STEP.worker_pool,
                analyzer_key=BETTERLEAKS_STEP.analyzer_key,
                check_kind=BETTERLEAKS_STEP.check_kind,
                target_kinds=frozenset({BETTERLEAKS_STEP.target_kind}),
                factory=(
                    partial(_open_betterleaks, settings.betterleaks, timeout)
                    if settings.betterleaks is not None
                    else None
                ),
            ),
            *(
                AnalyzerRegistration(
                    worker_pool=step.worker_pool,
                    analyzer_key=step.analyzer_key,
                    check_kind=step.check_kind,
                    target_kinds=frozenset({step.target_kind}),
                )
                for step in SUPPLY_CHAIN_PILOT.steps
            ),
        ),
        pool_factories=pool_factories,
    )
