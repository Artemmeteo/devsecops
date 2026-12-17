import json
from unittest.mock import Mock
from uuid import UUID

import httpx2
import pytest
from pydantic import JsonValue, SecretStr
from role_test_helpers import TracingTelemetry
from test_context_evidence_role import MARKER, file_finding

from project_review import models as m
from project_review.application.budget import (
    InMemoryReviewBudgetLedger,
    ReviewBudget,
    ReviewBudgetLimits,
)
from project_review.application.errors import TransientRoleError
from project_review.infrastructure.agents import providers
from project_review.infrastructure.agents.education_limits import EducationTransport
from project_review.infrastructure.agents.evidence import PydanticAIContextEvidenceVerifier
from project_review.infrastructure.agents.exchange_timeout import ReviewExchangeTimeoutTransport
from project_review.infrastructure.agents.prompts import role_instructions
from project_review.infrastructure.agents.recommendations import (
    PydanticAIContextRecommendationWriter,
)
from project_review.infrastructure.agents.settings import (
    ProviderName,
    RoleModelSettings,
    resolve_review_worker_settings,
)

PROVIDER_URLS: dict[ProviderName, str] = {
    "openrouter": "https://openrouter.ai/api/v1/chat/completions",
    "education_gateway": "https://ftii.llm.actcognitive.org/v1/chat/completions",
}
WORKER_JSON = json.dumps(
    {
        "providers": {
            "openrouter": {
                "evidence": {
                    "model_id": "vendor/reader",
                    "prompt_version": 3,
                    "allowed_endpoints": ["reader-host/fp8"],
                },
                "recommendations": {
                    "model_id": "vendor/writer",
                    "prompt_version": 2,
                    "allowed_endpoints": ["writer-host"],
                },
            },
            "education_gateway": {
                "evidence": {"model_id": "bonsai2-27b", "prompt_version": 3},
                "recommendations": {"model_id": "bonsai2-27b", "prompt_version": 2},
            },
        }
    }
)
FILE_LINES = (
    "Начало окна",
    f"  {MARKER}  ",
    "Конец окна",
    "synthetic-outside-window",
    "synthetic-end-of-file",
)
REASON = "Описание и контекст согласуются."
GROUP_ID = "fixture-group"


def coverage_summary() -> m.ReviewCoverageSummary:
    return m.ReviewCoverageSummary(
        outcome="partial",
        omissions=(),
        executions=tuple(
            m.ReviewExecutionCoverage(
                execution_id=UUID(int=index),
                result_id=UUID(int=index + 10),
                target_id="a" * 64,
                analyzer_key="fixture-scanner",
                outcome="partial",
                reason_code="scope_limited",
                coverage=m.Coverage(unit="file", expected=3, checked=2, skipped=1, failed=0),
            )
            for index in (1, 2)
        ),
    )


def read_role_request(
    request: httpx2.Request,
    role: m.Role,
    settings: RoleModelSettings,
    tool: str,
    key: SecretStr,
) -> dict[str, JsonValue]:
    assert str(request.url) == PROVIDER_URLS[settings.provider]
    assert request.headers.get_list("authorization") == [f"Bearer {key.get_secret_value()}"]
    body = json.loads(request.content)
    assert body["model"] == settings.model_id
    assert body.get("max_completion_tokens", body.get("max_tokens")) == settings.max_output_tokens
    if settings.provider == "openrouter":
        assert body["provider"] == {
            "zdr": True,
            "data_collection": "deny",
            "require_parameters": True,
            "allow_fallbacks": False,
            "only": list(settings.allowed_endpoints),
        }
    else:
        assert "provider" not in body
    (output_tool,) = body["tools"]
    assert output_tool["type"] == "function" and output_tool["function"]["name"] == tool
    instructions, user_input = body["messages"]
    assert instructions["role"] in ("system", "developer")
    text = instructions["content"]
    assert "на русском языке" in text
    assert text.strip() == role_instructions(role, settings.prompt_version).strip()
    assert user_input["role"] == "user"
    for outside in (*FILE_LINES[3:], "get_finding", "read_excerpt"):
        assert outside not in request.content.decode()
    return json.loads(user_input["content"])


def tool_response(
    settings: RoleModelSettings, tool: str, arguments: dict[str, JsonValue], usage: tuple[int, int]
) -> httpx2.Response:
    prompt_tokens, completion_tokens = usage
    routing = (
        {"provider": settings.allowed_endpoints[0]} if settings.provider == "openrouter" else {}
    )
    return httpx2.Response(
        200,
        json={
            "id": "synthetic-completion",
            "created": 1,
            "object": "chat.completion",
            "model": settings.model_id,
            **routing,
            "choices": [
                {
                    "index": 0,
                    "finish_reason": "tool_calls",
                    "message": {
                        "role": "assistant",
                        "tool_calls": [
                            {
                                "id": "synthetic-tool-call",
                                "type": "function",
                                "function": {"name": tool, "arguments": json.dumps(arguments)},
                            }
                        ],
                    },
                }
            ],
            "usage": {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": prompt_tokens + completion_tokens,
            },
        },
    )


async def run_context_flow(
    provider: ProviderName, *, writer_status: int = 200
) -> list[dict[str, JsonValue]]:
    config = resolve_review_worker_settings(WORKER_JSON, provider)
    key = SecretStr(f"synthetic-{provider}")
    prepared = file_finding(50, "src/fixture.py", "\n".join(FILE_LINES[:3]))
    assert prepared.excerpt is not None
    limits = ReviewBudgetLimits(max_requests=2)
    ledger = InMemoryReviewBudgetLedger(UUID(int=20), limits)
    budget = ReviewBudget(ledger, limits)
    telemetry = TracingTelemetry()
    seen: list[dict[str, JsonValue]] = []

    def send(request: httpx2.Request) -> httpx2.Response:
        if not seen:
            evidence = config.models.evidence
            tool = "submit_evidence_verdict"
            seen.append(read_role_request(request, "evidence_verifier", evidence, tool, key))
            return tool_response(
                evidence,
                tool,
                {
                    "assessments": [
                        {
                            "ref": "f1",
                            "excerpt_id": "e1",
                            "verdict": "supported",
                            "rationale": REASON,
                        }
                    ]
                },
                (19, 7),
            )
        assert len(seen) == 1, "unexpected retry after the writer's first request"
        writer = config.models.recommendations
        tool = "submit_recommendation"
        seen.append(read_role_request(request, "recommendation_writer", writer, tool, key))
        if writer_status != 200:
            return httpx2.Response(writer_status, json={"error": {"message": "synthetic outage"}})
        return tool_response(
            writer,
            tool,
            {
                "recommendations": [
                    {
                        "action": "Исправь настройку доступа.",
                        "priority": "high",
                        "rationale": "Это ограничит доступ.",
                        "finding_refs": ["f1"],
                        "excerpt_ids": ["e1"],
                    }
                ]
            },
            (13, 11),
        )

    def reject_other_gateway(request: httpx2.Request) -> httpx2.Response:
        pytest.fail(f"unexpected fallback to {request.url.host}")

    transports = {
        name: httpx2.MockTransport(send if name == provider else reject_other_gateway)
        for name in PROVIDER_URLS
    }
    async with providers.open_review_models(
        config.models, api_keys={provider: key}, transports=transports
    ) as models:
        verifier = PydanticAIContextEvidenceVerifier(
            models.evidence, config.models.evidence, telemetry=telemetry
        )
        writer = PydanticAIContextRecommendationWriter(
            models.recommendations, config.models.recommendations, telemetry=telemetry
        )
        (verdict,), evidence_provenance = await verifier.verify((prepared,), budget=budget)
        assert (ledger.requests_used, ledger.tokens_used) == (1, 26)
        assert verdict.verdict == "supported"
        assert verdict.finding_ref == prepared.finding.ref
        assert verdict.excerpt_ref == prepared.excerpt.ref
        assert all(line.strip() not in verdict.model_dump_json() for line in FILE_LINES)
        summary = coverage_summary()
        supported = ((prepared, verdict),)
        if writer_status != 200:
            with pytest.raises(TransientRoleError, match=r"^review_role_unavailable$"):
                await writer.recommend(GROUP_ID, supported, summary, budget=budget)
            assert len(seen) == ledger.requests_used == 2
            return seen
        (recommendation,), writer_provenance = await writer.recommend(
            GROUP_ID, supported, summary, budget=budget
        )

    assert recommendation.group_id == GROUP_ID
    assert recommendation.finding_refs == (prepared.finding.ref,)
    assert recommendation.excerpt_refs == (prepared.excerpt.ref,)
    assert all(line.strip() not in recommendation.model_dump_json() for line in FILE_LINES)
    for provenance, role, settings, version in (
        (evidence_provenance, "evidence_verifier", config.models.evidence, 3),
        (writer_provenance, "recommendation_writer", config.models.recommendations, 2),
    ):
        assert provenance.role == role
        assert provenance.provider == provider and provenance.prompt_version == version
        assert provenance.requested_model_id == provenance.reported_model_id == settings.model_id
    assert [observation.charged_tokens for observation in telemetry.model_observations] == [26, 24]
    assert (ledger.requests_used, ledger.tokens_used) == (2, 50)
    return seen


async def test_context_roles_send_equivalent_http_inputs(monkeypatch: pytest.MonkeyPatch) -> None:
    quota = Mock(wraps=EducationTransport)
    quota_requests: list[EducationTransport] = []
    handle_request = EducationTransport.handle_async_request

    async def record_quota_request(
        transport: EducationTransport, request: httpx2.Request
    ) -> httpx2.Response:
        quota_requests.append(transport)
        return await handle_request(transport, request)

    monkeypatch.setattr(EducationTransport, "handle_async_request", record_quota_request)
    monkeypatch.setattr(providers, "EducationTransport", quota)
    router = await run_context_flow("openrouter")
    quota.assert_not_called()
    assert not quota_requests
    gateway = await run_context_flow("education_gateway")
    quota.assert_called_once()
    assert isinstance(quota.call_args.args[0], ReviewExchangeTimeoutTransport)
    verifier_quota, writer_quota = quota_requests
    assert verifier_quota is writer_quota

    assert router == gateway
    verify, recommend = router
    assert set(verify) == {"findings"}
    assert set(recommend) == {"findings", "coverage"}
    assert isinstance(verify["findings"], list)
    (evidence,) = verify["findings"]
    assert isinstance(evidence, dict)
    assert evidence["source_excerpt"] == {
        "excerpt_id": "e1",
        "path": "src/fixture.py",
        "start_line": 1,
        "end_line": 3,
        "text": "\n".join(FILE_LINES[:3]),
    }
    assert evidence["context"] == {
        "origin": "rule_bundle",
        "title": "Правило",
        "description": "Описание",
        "remediation": "Совет",
    }
    assert recommend["findings"] == [
        evidence | {"verdict": {"status": "assessed", "verdict": "supported", "rationale": REASON}}
    ]
    assert recommend["coverage"] == {
        "outcome": "partial",
        "omissions": [],
        "executions": [
            {
                "analyzer_key": "fixture-scanner",
                "outcome": "partial",
                "reason_code": "scope_limited",
                "unit": "file",
                "execution_count": 2,
                "expected": 6,
                "checked": 4,
                "skipped": 2,
                "failed": 0,
                "reason_codes": [],
                "limitations": [],
            }
        ],
    }


@pytest.mark.parametrize("provider", PROVIDER_URLS)
@pytest.mark.parametrize("status", [429, 503])
async def test_context_writer_gateway_failure_stays_on_selected_gateway(
    provider: ProviderName, status: int
) -> None:
    await run_context_flow(provider, writer_status=status)
