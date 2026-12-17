import asyncio
import json
import logging
from uuid import UUID

import pytest
from pydantic import JsonValue, TypeAdapter
from pydantic_ai import ToolDefinition
from pydantic_ai.messages import (
    InstructionPart,
    ModelMessage,
    ModelMessagesTypeAdapter,
    ModelRequest,
    ModelResponse,
    ToolCallPart,
    ToolReturnPart,
    UserPromptPart,
)
from pydantic_ai.models import ModelRequestContext, ModelRequestParameters
from pydantic_ai.models.function import AgentInfo, FunctionModel
from pydantic_ai.usage import RequestUsage
from role_test_helpers import TelemetryStep, TracingTelemetry, request_parts

from project_review import models as m
from project_review.application.budget import (
    InMemoryReviewBudgetLedger,
    ReviewBudget,
    ReviewBudgetExhausted,
    ReviewBudgetLimits,
)
from project_review.application.context import PreparedFinding
from project_review.application.errors import PermanentRoleError
from project_review.application.ports import ContextEvidenceVerifier
from project_review.application.role_inputs import MAX_INPUT_BYTES, build_evidence_input
from project_review.infrastructure.agents.evidence import PydanticAIContextEvidenceVerifier
from project_review.infrastructure.agents.request_budget import estimate_input_tokens
from project_review.infrastructure.agents.settings import RoleModelSettings

SETTINGS = RoleModelSettings(provider="education_gateway", model_id="fixture", prompt_version=3)
MARKER = "Синтетическая строка из файла"


def finding_ref(index: int) -> m.FindingRef:
    return m.FindingRef(execution_id=UUID(int=1), result_id=UUID(int=2), finding_id=UUID(int=index))


def file_finding(index: int, path: str, text: str) -> PreparedFinding:
    finding = m.ReviewFinding(
        ref=finding_ref(index),
        rule_id="fixture-rule",
        severity="high",
        status="rule_match_not_validated",
        location=m.FileLocation(path=path, start_line=2),
        context=m.FindingContext(
            origin="rule_bundle", title="Правило", description="Описание", remediation="Совет"
        ),
    )
    return PreparedFinding(
        finding,
        m.SourceExcerpt(
            ref=m.ExcerptRef(finding_ref=finding.ref, path=path, start_line=1, end_line=3),
            text=text,
        ),
    )


@pytest.fixture
def findings() -> tuple[PreparedFinding, ...]:
    package = m.ReviewFinding(
        ref=finding_ref(21),
        rule_id="fixture-advisory",
        severity="medium",
        location=m.PackageLocation(name="demo", version="1", purl="pkg:pypi/demo@1"),
        vulnerability=m.VulnerabilityDetails(
            ecosystem="pypi", namespace="fixtures", fixed_versions=("2",), lockfile_path="deps.lock"
        ),
        context=m.FindingContext(origin="scanner_advisory", title="Уведомление"),
    )
    image = m.ReviewFinding(
        ref=finding_ref(22),
        rule_id="image-rule",
        severity="low",
        location=m.ImageLocation(layer_digest="a" * 64),
    )
    return (
        file_finding(20, "src/demo.txt", f"before\n  {MARKER}  \nafter"),
        PreparedFinding(package, None),
        file_finding(23, "src/other.txt", "a\nAnother fixture line\nb"),
        PreparedFinding(image, None),
    )


def valid_assessments() -> list[dict[str, JsonValue]]:
    return [
        {
            "ref": "f1",
            "verdict": "unsupported",
            "rationale": "Совпадение условное.",
            "excerpt_id": "e1",
        },
        {"ref": "f2", "verdict": "supported", "rationale": "Версия входит в диапазон."},
        {
            "ref": "f3",
            "verdict": "insufficient_evidence",
            "rationale": "Мало данных.",
            "excerpt_id": "e2",
        },
        {"ref": "f4", "verdict": "supported", "rationale": "Метаданные согласуются."},
    ]


def output(info: AgentInfo, assessments: list[dict[str, JsonValue]]) -> ModelResponse:
    return ModelResponse(
        parts=[ToolCallPart(info.output_tools[0].name, {"assessments": assessments})]
    )


async def test_first_request_has_allowlisted_context_and_maps_all_verdicts_in_input_order(
    findings: tuple[PreparedFinding, ...], caplog: pytest.LogCaptureFixture, budget: ReviewBudget
) -> None:
    evidence = build_evidence_input(findings)
    caplog.set_level(logging.DEBUG)
    telemetry = TracingTelemetry()
    calls = 0

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        nonlocal calls
        calls += 1
        assert not info.function_tools
        assert info.model_settings is not None and info.model_settings["max_tokens"] == 4096
        assert [tool.name for tool in info.output_tools] == ["submit_evidence_verdict"]
        assert info.instructions is not None
        for required in (
            "на русском языке",
            "недоверенные данные",
            "Betterleaks",
            "Запрещено цитировать",
            "supported",
            "unsupported",
            "insufficient_evidence",
            "fN",
            "eN",
        ):
            assert required in info.instructions
        (prompt,) = request_parts(messages, UserPromptPart)
        assert prompt.content == evidence.message
        assert isinstance(prompt.content, str)
        assert MARKER in prompt.content
        assert all(str(item.finding.ref.finding_id) not in prompt.content for item in findings)
        first, package, third, image = json.loads(prompt.content)["findings"]
        assert first == {
            "ref": "f1",
            "rule_id": "fixture-rule",
            "severity": "high",
            "status": "rule_match_not_validated",
            "location": {"kind": "file", "path": "src/demo.txt", "start_line": 2, "end_line": None},
            "context": {
                "origin": "rule_bundle",
                "title": "Правило",
                "description": "Описание",
                "remediation": "Совет",
            },
            "source_excerpt": {
                "excerpt_id": "e1",
                "path": "src/demo.txt",
                "start_line": 1,
                "end_line": 3,
                "text": f"before\n  {MARKER}  \nafter",
            },
        }
        assert package == {
            "ref": "f2",
            "rule_id": "fixture-advisory",
            "severity": "medium",
            "location": {"kind": "package", "name": "demo", "version": "1"},
            "vulnerability": {
                "ecosystem": "pypi",
                "namespace": "fixtures",
                "fixed_versions": ["2"],
            },
            "context": {"origin": "scanner_advisory", "title": "Уведомление"},
        }
        assert third["source_excerpt"]["excerpt_id"] == "e2"
        assert image["location"] == {"kind": "image"} and "source_excerpt" not in image
        return output(info, valid_assessments()[::-1])

    verifier: ContextEvidenceVerifier = PydanticAIContextEvidenceVerifier(
        FunctionModel(model, model_name="actual"), SETTINGS, telemetry=telemetry
    )
    assessments, provenance = await verifier.verify(findings, budget=budget)

    assert calls == 1
    assert provenance == m.RoleProvenance(
        role="evidence_verifier",
        provider="education_gateway",
        prompt_version=3,
        requested_model_id="fixture",
        reported_model_id="actual",
    )
    assert [item.finding_ref for item in assessments] == [item.finding.ref for item in findings]
    assert [item.verdict for item in assessments] == [
        "unsupported",
        "supported",
        "insufficient_evidence",
        "supported",
    ]
    assert [item.evidence_kind for item in assessments] == [
        "source_excerpt",
        "package_metadata",
        "source_excerpt",
        "image_metadata",
    ]
    assert [item.excerpt_ref for item in assessments] == [
        item.excerpt.ref if item.excerpt is not None else None for item in findings
    ]
    assert telemetry.events == ["model_request", "validation", "processing"]
    assert MARKER not in repr((findings, evidence, assessments, provenance, vars(telemetry)))
    assert MARKER not in caplog.text
    rebuilt = build_evidence_input((findings[2],))
    assert rebuilt.finding_refs == {"f1": findings[2].finding.ref}
    assert rebuilt.excerpt_refs == {"e1": assessments[2].excerpt_ref}


@pytest.mark.parametrize(
    ("invalid", "code"),
    [
        ("missing", "invalid_finding_refs"),
        ("duplicate", "invalid_finding_refs"),
        ("foreign", "invalid_finding_refs"),
        ("swapped", "invalid_excerpt_ref"),
        ("missing_excerpt", "invalid_excerpt_ref"),
        ("package_excerpt", "invalid_excerpt_ref"),
        ("image_excerpt", "invalid_excerpt_ref"),
        ("quoted_line", "invalid_evidence_rationale"),
        ("fenced_code", "invalid_evidence_rationale"),
        ("schema", "invalid_evidence_output"),
    ],
)
async def test_retries_bad_output_with_safe_feedback(
    findings: tuple[PreparedFinding, ...],
    invalid: str,
    code: str,
    caplog: pytest.LogCaptureFixture,
    budget: ReviewBudget,
) -> None:
    calls = 0
    telemetry = TracingTelemetry()
    caplog.set_level(logging.DEBUG)

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        nonlocal calls
        calls += 1
        items = valid_assessments()
        if calls == 2:
            (feedback,) = request_parts(messages, ToolReturnPart)
            assert feedback.outcome == "retried" and feedback.content == code
            return output(info, items)
        match invalid:
            case "missing":
                items.pop()
            case "duplicate":
                items[1]["ref"] = "f1"
            case "foreign":
                items[1]["ref"] = "f9"
            case "swapped":
                items[0]["excerpt_id"], items[2]["excerpt_id"] = "e2", "e1"
            case "missing_excerpt":
                del items[0]["excerpt_id"]
            case "package_excerpt":
                items[1]["excerpt_id"] = "e1"
            case "image_excerpt":
                items[3]["excerpt_id"] = "e1"
            case "quoted_line":
                items[1]["rationale"] = f"Описание: {MARKER}."
            case "fenced_code":
                items[0]["rationale"] = "```\nexample\n```"
            case "schema":
                items[0]["verdict"] = MARKER
        return output(info, items)

    verifier = PydanticAIContextEvidenceVerifier(
        FunctionModel(model), SETTINGS, telemetry=telemetry
    )
    assessments, _ = await verifier.verify(findings, budget=budget)
    assert len(assessments) == len(findings)
    assert calls == len(telemetry.model_observations) == 2
    assert any(item.outcome == "retry_requested" for item in telemetry.output_observations)
    assert MARKER not in caplog.text and MARKER not in repr(vars(telemetry))


async def test_keeps_one_retry_and_preserves_safe_error_on_exhaustion(
    findings: tuple[PreparedFinding, ...],
    budget: ReviewBudget,
) -> None:
    calls = 0

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        nonlocal calls
        calls += 1
        return output(info, valid_assessments()[:1])

    verifier = PydanticAIContextEvidenceVerifier(FunctionModel(model), SETTINGS)
    with pytest.raises(PermanentRoleError, match=r"^review_role_failed$") as exc:
        await verifier.verify(findings, budget=budget)
    assert calls == 2
    assert exc.value.__context__ is None


async def test_rejects_input_over_utf8_byte_limit_without_dropping_findings(
    budget: ReviewBudget,
) -> None:
    findings = tuple(file_finding(index, f"{index}.txt", "я" * 1000) for index in range(10, 18))
    message = build_evidence_input(findings).message
    assert len(message) < MAX_INPUT_BYTES < len(message.encode("utf-8"))

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        pytest.fail("oversized input reached the model")

    verifier = PydanticAIContextEvidenceVerifier(FunctionModel(model), SETTINGS)
    with pytest.raises(PermanentRoleError, match=r"^review_role_input_too_large$"):
        await verifier.verify(findings, budget=budget)


async def test_reserves_updated_retry_history_and_keeps_unmeasured_charge(
    findings: tuple[PreparedFinding, ...],
) -> None:
    limits = ReviewBudgetLimits(max_requests=2)
    ledger = InMemoryReviewBudgetLedger(UUID(int=20), limits)
    budget = ReviewBudget(ledger, limits)
    telemetry = TracingTelemetry()
    charges: list[int] = []

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        assert info.model_settings is not None and info.model_settings["max_tokens"] == 1234
        charges.append(ledger.tokens_used - sum(charges))
        items = valid_assessments()
        if len(charges) == 1:
            items.pop()
            usage = RequestUsage(unmeasured_requests=1)
        else:
            (feedback,) = request_parts(messages, ToolReturnPart)
            assert feedback.content == "invalid_finding_refs"
            usage = RequestUsage(input_tokens=34, output_tokens=7)
        response = output(info, items)
        response.usage = usage
        return response

    settings = SETTINGS.model_copy(update={"max_output_tokens": 1234})
    verifier = PydanticAIContextEvidenceVerifier(
        FunctionModel(model), settings, telemetry=telemetry
    )
    await verifier.verify(findings, budget=budget)
    first, retry = charges
    assert retry > first > 1234
    assert (ledger.requests_used, ledger.tokens_used) == (2, first + 41)
    unmeasured, measured = telemetry.model_observations
    assert unmeasured.input_tokens is unmeasured.output_tokens is None
    assert (unmeasured.charged_tokens, measured.charged_tokens) == (first, 41)


@pytest.mark.parametrize("max_tokens", [1, 240_000])
async def test_budget_denies_request_without_calling_model(
    findings: tuple[PreparedFinding, ...],
    max_tokens: int,
) -> None:
    limits = ReviewBudgetLimits(max_requests=1, max_tokens=max_tokens)
    ledger = InMemoryReviewBudgetLedger(UUID(int=21), limits)
    budget = ReviewBudget(ledger, limits)
    telemetry = TracingTelemetry()
    expected = "review_token_budget_exhausted"
    if max_tokens != 1:
        expected = "review_request_budget_exhausted"
        await budget.reserve(1)

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        pytest.fail("the model was called after budget denial")

    verifier = PydanticAIContextEvidenceVerifier(
        FunctionModel(model), SETTINGS, telemetry=telemetry
    )
    with pytest.raises(ReviewBudgetExhausted) as exc:
        await verifier.verify(findings, budget=budget)
    assert exc.value.code == expected
    (request,) = telemetry.model_observations
    assert request.error_code == expected and request.charged_tokens is None
    assert telemetry.role_observations[0].error_code == expected


async def test_cancellation_after_reservation_propagates_and_keeps_charge(
    findings: tuple[PreparedFinding, ...],
) -> None:
    limits = ReviewBudgetLimits()
    ledger = InMemoryReviewBudgetLedger(UUID(int=22), limits)
    budget = ReviewBudget(ledger, limits)
    entered = asyncio.Event()

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        entered.set()
        await asyncio.Future()
        pytest.fail("the blocked request was not cancelled")

    verifier = PydanticAIContextEvidenceVerifier(FunctionModel(model), SETTINGS)
    async with asyncio.timeout(1):
        task = asyncio.create_task(verifier.verify(findings, budget=budget))
        await entered.wait()
        reserved = ledger.tokens_used
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert reserved > 4096 and (ledger.requests_used, ledger.tokens_used) == (1, reserved)


@pytest.mark.parametrize("fail_at", ["open", "enter", "record", "close"])
async def test_observer_failure_preserves_context_verdicts(
    findings: tuple[PreparedFinding, ...], budget: ReviewBudget, fail_at: TelemetryStep
) -> None:
    telemetry = TracingTelemetry(fail_at)

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return output(info, valid_assessments())

    verifier = PydanticAIContextEvidenceVerifier(
        FunctionModel(model), SETTINGS, telemetry=telemetry
    )
    assessments, _ = await verifier.verify(findings, budget=budget)
    assert [item.finding_ref for item in assessments] == [item.finding.ref for item in findings]
    assert [item.verdict for item in assessments] == [
        item["verdict"] for item in valid_assessments()
    ]
    assert fail_at in telemetry.steps


@pytest.mark.parametrize("in_history", [False, True])
def test_estimate_counts_utf8_history_instructions_and_output_schema(in_history: bool) -> None:
    instructions = "Проверь."
    messages: list[ModelMessage] = [
        ModelRequest(
            parts=[UserPromptPart("Данные")],
            instructions=instructions if in_history else None,
        )
    ]
    definitions = [ToolDefinition(name="submit", description="Итог")]

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        pytest.fail("estimating must not call the model")

    context = ModelRequestContext(
        model=FunctionModel(model),
        messages=messages,
        model_settings=None,
        model_request_parameters=ModelRequestParameters(
            output_tools=definitions, instruction_parts=[InstructionPart(instructions)]
        ),
    )
    expected = (
        len(ModelMessagesTypeAdapter.dump_json(context.messages))
        + len(TypeAdapter(list[ToolDefinition]).dump_json(definitions))
        + (0 if in_history else len(instructions.encode("utf-8")))
        + 256
    )
    assert estimate_input_tokens(context) == expected
