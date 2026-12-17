import asyncio
import time
from collections.abc import AsyncGenerator, Awaitable, Callable, Mapping
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass

import httpx2
from pydantic import SecretStr
from pydantic_ai.models.openai import OpenAIChatModel
from pydantic_ai.models.openrouter import (
    OpenRouterModel,
    OpenRouterModelSettings,
    OpenRouterProviderConfig,
)
from pydantic_ai.providers.openai_compatible import OpenAICompatibleProvider
from pydantic_ai.providers.openrouter import OpenRouterProvider
from pydantic_ai.settings import ModelSettings

from .education_limits import EducationTransport
from .exchange_timeout import ReviewExchangeTimeoutTransport
from .settings import ProviderName, ReviewModelSettings, RoleModelSettings, require_provider_api_key


@dataclass(frozen=True)
class ReviewModels:
    evidence: OpenAIChatModel
    recommendations: OpenAIChatModel


def _routing(role: RoleModelSettings) -> OpenRouterProviderConfig:
    return {
        "zdr": True,
        "require_parameters": True,
        "data_collection": "deny",
        "allow_fallbacks": False,
        "only": list(role.allowed_endpoints),
    }


def _model(
    role: RoleModelSettings, provider: OpenRouterProvider | OpenAICompatibleProvider
) -> OpenAIChatModel:
    if isinstance(provider, OpenRouterProvider):
        routing = OpenRouterModelSettings(
            max_tokens=role.max_output_tokens,
            openrouter_provider=_routing(role),
        )
        return OpenRouterModel(role.model_id, provider=provider, settings=routing)
    settings = ModelSettings(max_tokens=role.max_output_tokens)
    if role.reasoning_effort == "medium":
        settings["extra_body"] = {
            "chat_template_kwargs": {"enable_thinking": True, "reasoning_effort": "medium"}
        }
    return OpenAIChatModel(role.model_id, provider=provider, settings=settings)


@asynccontextmanager
async def open_review_models(
    settings: ReviewModelSettings,
    *,
    api_keys: Mapping[ProviderName, SecretStr] | None = None,
    transports: Mapping[ProviderName, httpx2.AsyncBaseTransport] | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> AsyncGenerator[ReviewModels]:
    if api_keys is None:
        keys = settings.api_keys()
    else:
        names = dict.fromkeys((settings.evidence.provider, settings.recommendations.provider))
        keys = {name: require_provider_api_key(name, api_keys.get(name)) for name in names}
    providers: dict[ProviderName, OpenRouterProvider | OpenAICompatibleProvider] = {}
    async with AsyncExitStack() as stack:
        for name, key in keys.items():
            transport: httpx2.AsyncBaseTransport = (
                transports[name]
                if transports is not None
                else httpx2.AsyncHTTPTransport(
                    retries=0,
                    trust_env=False,
                    limits=httpx2.Limits(max_connections=2, max_keepalive_connections=2),
                )
            )
            transport = ReviewExchangeTimeoutTransport(transport)
            if name == "education_gateway":
                transport = EducationTransport(transport, clock=clock, sleep=sleep)
            client = await stack.enter_async_context(
                httpx2.AsyncClient(
                    transport=transport,
                    timeout=httpx2.Timeout(60, connect=10, pool=10),
                    follow_redirects=False,
                    trust_env=False,
                )
            )
            if name == "openrouter":
                provider = OpenRouterProvider(api_key=key.get_secret_value(), http_client=client)
            else:
                provider = OpenAICompatibleProvider(
                    "education_gateway",
                    base_url="https://ftii.llm.actcognitive.org/v1",
                    api_key=key.get_secret_value(),
                    http_client=client,
                )
            provider.client.max_retries = 0
            providers[name] = provider
        evidence = settings.evidence
        evidence_model = _model(evidence, providers[evidence.provider])
        yield ReviewModels(
            evidence=evidence_model,
            recommendations=_model(
                settings.recommendations, providers[settings.recommendations.provider]
            ),
        )
