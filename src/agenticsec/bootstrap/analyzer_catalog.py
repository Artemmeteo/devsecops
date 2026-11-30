from collections.abc import AsyncIterator, Callable, Iterable, Mapping, Set
from contextlib import AbstractAsyncContextManager, AsyncExitStack, asynccontextmanager, nullcontext
from dataclasses import dataclass

from agenticsec.application.ports.project_scan import Analyzer
from agenticsec.project_runs.foundation_profile import FOUNDATION_CODE, FOUNDATION_CONFIG
from agenticsec.project_runs.jobs import CheckKind, WorkerPool
from agenticsec.project_runs.models import AnalyzerKey
from agenticsec.project_runs.profiles import AnalyzerProfile, TargetKind
from agenticsec.tools.foundation_scan import FoundationCodeAnalyzer, FoundationConfigAnalyzer


@dataclass(frozen=True, kw_only=True)
class AnalyzerRegistration:
    worker_pool: WorkerPool
    analyzer_key: AnalyzerKey
    check_kind: CheckKind
    target_kinds: frozenset[TargetKind]
    factory: Callable[[], AbstractAsyncContextManager[Analyzer]]


class AnalyzerCatalogError(ValueError):
    """An enabled profile or requested worker pool has an invalid configuration."""


class AnalyzerCatalog:
    def __init__(self, registrations: Iterable[AnalyzerRegistration]) -> None:
        self._pools: dict[WorkerPool, dict[AnalyzerKey, AnalyzerRegistration]] = {}
        for registration in registrations:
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

    @asynccontextmanager
    async def open_pool(self, pool: WorkerPool) -> AsyncIterator[dict[AnalyzerKey, Analyzer]]:
        registrations = self._pools.get(pool)
        if not registrations:
            raise AnalyzerCatalogError(
                f"No analyzer adapter is configured for Project Scan worker pool '{pool}'."
            )
        async with AsyncExitStack() as stack:
            adapters = {}
            for key, registration in registrations.items():
                adapters[key] = await stack.enter_async_context(registration.factory())
            yield adapters


def build_analyzer_catalog() -> AnalyzerCatalog:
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
        )
    )
