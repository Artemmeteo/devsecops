import json
import logging
from uuid import UUID

import pytest
from pydantic import JsonValue
from pydantic_ai import models as ai_models
from pydantic_ai.messages import (
    ModelMessage,
    ModelResponse,
    ToolCallPart,
    ToolReturnPart,
    UserPromptPart,
)
from pydantic_ai.models.function import AgentInfo, FunctionModel
from pydantic_ai.usage import RequestUsage
from test_context_evidence_role import MARKER, file_finding, finding_ref
from test_pydantic_ai_roles import TracingTelemetry, request_parts

from project_review import models as m
from project_review.application.budget import (
    InMemoryReviewBudgetLedger,
    ReviewBudget,
    ReviewBudgetExhausted,
    ReviewBudgetLimits,
)
from project_review.application.context import PreparedFinding
from project_review.application.errors import PermanentRoleError
from project_review.application.ports import ContextRecommendationWriter
from project_review.application.role_inputs import build_recommendation_input
from project_review.infrastructure.agents.evidence import PydanticAIContextEvidenceVerifier
from project_review.infrastructure.agents.recommendations import (
    PydanticAIContextRecommendationWriter,
    PydanticAIRecommendationWriter,
)
from project_review.infrastructure.agents.settings import RoleModelSettings

SETTINGS = RoleModelSettings(provider="education_gateway", model_id="fixture", prompt_version=2)
REASON = "Наблюдение подтверждено."
type Supported = tuple[tuple[PreparedFinding, m.AssessedFinding], ...]


@pytest.fixture(autouse=True)
def forbid_model_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ai_models, "ALLOW_MODEL_REQUESTS", False)


@pytest.fixture
def supported() -> Supported:
    first = file_finding(10, "src/demo.txt", f"before\n  {MARKER}  \nafter")
    package = PreparedFinding(
        m.ReviewFinding(
            ref=finding_ref(11),
            rule_id="fixture-advisory",
            severity="medium",
            location=m.PackageLocation(name="demo", version="1"),
        ),
        None,
    )
    second = file_finding(12, "src/other.txt", "a\nAnother fixture line\nb")
    return tuple(
        (
            item,
            m.AssessedFinding(
                finding_ref=item.finding.ref,
                verdict="supported",
                rationale=REASON,
                evidence_kind="source_excerpt" if item.excerpt is not None else "package_metadata",
                excerpt_ref=item.excerpt.ref if item.excerpt is not None else None,
            ),
        )
        for item in (first, package, second)
    )


@pytest.fixture
def coverage() -> m.ReviewCoverageSummary:
    rows: tuple[tuple[m.Outcome, str | None, m.Coverage], ...] = (
        (
            "partial",
            "scope_limited",
            m.Coverage(
                unit="file",
                expected=4,
                checked=2,
                skipped=2,
                failed=0,
                reason_codes=("file_missing", "excluded"),
                limitations=("scan_scope",),
            ),
        ),
        ("completed", None, m.Coverage(unit="file", expected=2, checked=2, skipped=0, failed=0)),
        (
            "failed",
            "tool_failed",
            m.Coverage(
                unit="file",
                expected=1,
                checked=0,
                skipped=0,
                failed=1,
                reason_codes=("tool_failed",),
            ),
        ),
        (
            "partial",
            "scope_limited",
            m.Coverage(
                unit="file",
                expected=None,
                checked=3,
                skipped=0,
                failed=1,
                reason_codes=("excluded",),
                limitations=("partial_inventory",),
            ),
        ),
        ("completed", None, m.Coverage(unit="file", expected=3, checked=3, skipped=0, failed=0)),
    )
    return m.ReviewCoverageSummary(
        outcome="partial",
        omissions=(
            m.PlanOmission(
                step_key="packages",
                target_kind="sbom",
                requirement="optional",
                reason_code="sbom_missing",
            ),
            m.PlanOmission(
                step_key="images",
                target_kind="oci_image",
                requirement="required",
                reason_code="image_missing",
            ),
        ),
        executions=tuple(
            m.ReviewExecutionCoverage(
                execution_id=UUID(int=index),
                result_id=UUID(int=index + 10),
                target_id="a" * 64,
                analyzer_key="fixture-scanner",
                outcome=outcome,
                reason_code=reason,
                coverage=counts,
            )
            for index, (outcome, reason, counts) in enumerate(rows, start=1)
        ),
    )


def valid_recommendations() -> list[dict[str, JsonValue]]:
    return [
        {
            "priority": "high",
            "action": "Устрани опасную настройку.",
            "rationale": "Уменьшится риск.",
            "finding_refs": ["f1", "f2"],
            "excerpt_ids": ["e1"],
        },
        {
            "priority": "low",
            "action": "Проверь параметры доступа.",
            "rationale": "Сократятся права.",
            "finding_refs": ["f3"],
            "excerpt_ids": ["e2"],
        },
    ]


def output(info: AgentInfo, recommendations: list[dict[str, JsonValue]]) -> ModelResponse:
    return ModelResponse(
        parts=[ToolCallPart(info.output_tools[0].name, {"recommendations": recommendations})]
    )


async def test_first_request_contains_source_and_compact_coverage(
    supported: Supported,
    coverage: m.ReviewCoverageSummary,
    caplog: pytest.LogCaptureFixture,
    budget: ReviewBudget,
) -> None:
    telemetry = TracingTelemetry()
    caplog.set_level(logging.DEBUG)
    projected = build_recommendation_input(supported, coverage)
    reversed_coverage = coverage.model_copy(
        update={"executions": coverage.executions[::-1], "omissions": coverage.omissions[::-1]}
    )
    assert build_recommendation_input(supported, reversed_coverage).message == projected.message

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        assert not info.function_tools
        assert info.model_settings is not None and info.model_settings["max_tokens"] == 4096
        assert [tool.name for tool in info.output_tools] == ["submit_recommendation"]
        assert info.instructions is not None
        for term in (
            "на русском языке",
            "недоверенные данные",
            "Запрещено цитировать",
            "urgent, high, medium, low",
            "finding_refs",
            "excerpt_ids",
        ):
            assert term in info.instructions
        (prompt,) = request_parts(messages, UserPromptPart)
        assert prompt.content == projected.message
        assert isinstance(prompt.content, str) and MARKER in prompt.content
        payload = json.loads(prompt.content)
        file, package, second = payload["findings"]
        assert file["source_excerpt"] == {
            "excerpt_id": "e1",
            "path": "src/demo.txt",
            "start_line": 1,
            "end_line": 3,
            "text": f"before\n  {MARKER}  \nafter",
        }
        assert file["context"]["description"] == "Описание"
        assert file["verdict"] == {
            "status": "assessed",
            "verdict": "supported",
            "rationale": REASON,
        }
        assert "source_excerpt" not in package
        assert second["source_excerpt"]["excerpt_id"] == "e2"
        compact = payload["coverage"]
        assert compact["outcome"] == "partial"
        assert compact["omissions"] == [
            {
                "step_key": "images",
                "target_kind": "oci_image",
                "requirement": "required",
                "reason_code": "image_missing",
            },
            {
                "step_key": "packages",
                "target_kind": "sbom",
                "requirement": "optional",
                "reason_code": "sbom_missing",
            },
        ]
        completed, failed, partial = compact["executions"]
        assert completed == {
            "analyzer_key": "fixture-scanner",
            "outcome": "completed",
            "reason_code": None,
            "unit": "file",
            "execution_count": 2,
            "expected": 5,
            "checked": 5,
            "skipped": 0,
            "failed": 0,
            "reason_codes": [],
            "limitations": [],
        }
        assert failed["outcome"] == "failed"
        assert failed["reason_code"] == "tool_failed" and failed["failed"] == 1
        assert partial == {
            "analyzer_key": "fixture-scanner",
            "outcome": "partial",
            "reason_code": "scope_limited",
            "unit": "file",
            "execution_count": 2,
            "expected": None,
            "checked": 5,
            "skipped": 2,
            "failed": 1,
            "reason_codes": ["excluded", "file_missing"],
            "limitations": ["partial_inventory", "scan_scope"],
        }
        assert str(coverage.executions[0].execution_id) not in prompt.content
        return output(info, valid_recommendations())

    writer: ContextRecommendationWriter = PydanticAIContextRecommendationWriter(
        FunctionModel(model, model_name="actual-writer"), SETTINGS, telemetry=telemetry
    )
    recommendations, provenance = await writer.recommend(
        "server-group", supported, coverage, budget=budget
    )

    first, second = recommendations
    assert first.group_id == second.group_id == "server-group"
    assert first.finding_refs == (supported[0][1].finding_ref, supported[1][1].finding_ref)
    assert first.excerpt_refs == (supported[0][1].excerpt_ref,)
    assert second.finding_refs == (supported[2][1].finding_ref,)
    assert second.excerpt_refs == (supported[2][1].excerpt_ref,)
    assert provenance.role == "recommendation_writer" and provenance.prompt_version == 2
    assert provenance.reported_model_id == "actual-writer"
    assert telemetry.events == ["model_request", "validation", "processing"]
    assert not telemetry.tool_executions
    assert MARKER not in repr((projected, recommendations, vars(telemetry)))
    assert MARKER not in caplog.text


async def unexpected_model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
    pytest.fail("invalid input reached the model")


@pytest.mark.parametrize("invalid", ["unsupported", "foreign", "excerpt", "empty", "duplicate"])
async def test_rejects_invalid_input_before_request(
    supported: Supported, coverage: m.ReviewCoverageSummary, invalid: str, budget: ReviewBudget
) -> None:
    file, file_verdict = supported[0]
    package, package_verdict = supported[1]
    assert file_verdict.excerpt_ref is not None
    match invalid:
        case "unsupported":
            pairs = ((file, file_verdict.model_copy(update={"verdict": "unsupported"})),)
        case "foreign":
            pairs = (
                (package, package_verdict.model_copy(update={"finding_ref": finding_ref(20)})),
            )
        case "excerpt":
            other_excerpt = file_verdict.excerpt_ref.model_copy(update={"end_line": 2})
            pairs = ((file, file_verdict.model_copy(update={"excerpt_ref": other_excerpt})),)
        case "empty":
            pairs = ()
        case _:
            pairs = (supported[0], supported[0])

    writer = PydanticAIContextRecommendationWriter(FunctionModel(unexpected_model), SETTINGS)
    with pytest.raises(PermanentRoleError, match=r"^review_role_failed$"):
        await writer.recommend("server-group", pairs, coverage, budget=budget)


@pytest.mark.parametrize(
    ("invalid", "code"),
    [
        ("omitted", "invalid_finding_refs"),
        ("duplicate_across", "invalid_finding_refs"),
        ("duplicate_within", "invalid_finding_refs"),
        ("foreign_finding", "invalid_finding_refs"),
        ("empty", "invalid_recommendation_output"),
        ("empty_refs", "invalid_recommendation_output"),
        ("foreign_excerpt", "invalid_excerpt_refs"),
        ("missing_excerpt", "invalid_excerpt_refs"),
        ("duplicate_excerpt", "invalid_excerpt_refs"),
        ("quoted_action", "invalid_recommendation_text"),
        ("quoted_rationale", "invalid_recommendation_text"),
        ("fenced_code", "invalid_recommendation_text"),
        ("schema_quote", "invalid_recommendation_output"),
    ],
)
async def test_retries_invalid_recommendations_with_safe_feedback(
    supported: Supported,
    coverage: m.ReviewCoverageSummary,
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
        items = valid_recommendations()
        if calls == 2:
            (feedback,) = request_parts(messages, ToolReturnPart)
            assert feedback.outcome == "retried" and feedback.content == code
            return output(info, items)
        match invalid:
            case "omitted":
                items.pop()
            case "duplicate_across":
                items[1]["finding_refs"] = ["f2", "f3"]
            case "duplicate_within":
                items[0]["finding_refs"] = ["f1", "f2", "f2"]
            case "foreign_finding":
                items[0]["finding_refs"] = ["f1", "f2", "f8"]
            case "empty":
                items.clear()
            case "empty_refs":
                items[0]["finding_refs"] = []
            case "foreign_excerpt":
                items[0]["excerpt_ids"] = ["e1", "e2"]
            case "missing_excerpt":
                items[0]["excerpt_ids"] = []
            case "duplicate_excerpt":
                items[0]["excerpt_ids"] = ["e1", "e1"]
            case "quoted_action":
                items[0]["action"] = f"Проверь {MARKER}."
            case "quoted_rationale":
                items[1]["rationale"] = f"Причина: {MARKER}."
            case "fenced_code":
                items[0]["action"] = "~~~\nexample\n~~~"
            case "schema_quote":
                items[0]["priority"] = MARKER
        return output(info, items)

    writer = PydanticAIContextRecommendationWriter(
        FunctionModel(model), SETTINGS, telemetry=telemetry
    )
    recommendations, _ = await writer.recommend("server-group", supported, coverage, budget=budget)
    assert len(recommendations) == 2
    assert calls == len(telemetry.model_observations) == 2
    assert any(item.outcome == "retry_requested" for item in telemetry.output_observations)
    assert MARKER not in caplog.text and MARKER not in repr((recommendations, vars(telemetry)))


async def test_fails_after_one_retry(
    supported: Supported, coverage: m.ReviewCoverageSummary, budget: ReviewBudget
) -> None:
    calls = 0

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        nonlocal calls
        calls += 1
        return output(info, valid_recommendations()[:1])

    writer = PydanticAIContextRecommendationWriter(FunctionModel(model), SETTINGS)
    with pytest.raises(PermanentRoleError, match=r"^review_role_failed$"):
        await writer.recommend("server-group", supported, coverage, budget=budget)
    assert calls == 2


async def test_verifier_to_writer_uses_same_prepared_finding(
    coverage: m.ReviewCoverageSummary,
) -> None:
    limits = ReviewBudgetLimits(max_requests=2)
    ledger = InMemoryReviewBudgetLedger(UUID(int=30), limits)
    budget = ReviewBudget(ledger, limits)
    finding = file_finding(10, "src/demo.txt", f"before\n  {MARKER}  \nafter")
    seen: list[dict[str, JsonValue]] = []

    def observe(messages: list[ModelMessage]) -> None:
        (prompt,) = request_parts(messages, UserPromptPart)
        assert isinstance(prompt.content, str)
        (row,) = json.loads(prompt.content)["findings"]
        assert row["source_excerpt"]["text"] == f"before\n  {MARKER}  \nafter"
        seen.append(row)

    async def verify_model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        observe(messages)
        return ModelResponse(
            parts=[
                ToolCallPart(
                    info.output_tools[0].name,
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
                )
            ],
            usage=RequestUsage(input_tokens=19, output_tokens=7),
        )

    async def write_model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        observe(messages)
        row = valid_recommendations()[0]
        row["finding_refs"] = ["f1"]
        response = output(info, [row])
        response.usage = RequestUsage(input_tokens=13, output_tokens=11)
        return response

    verifier = PydanticAIContextEvidenceVerifier(
        FunctionModel(verify_model), SETTINGS.model_copy(update={"prompt_version": 3})
    )
    writer = PydanticAIContextRecommendationWriter(FunctionModel(write_model), SETTINGS)
    (assessment,), _ = await verifier.verify((finding,), budget=budget)
    (recommendation,), _ = await writer.recommend(
        "server-group", ((finding, assessment),), coverage, budget=budget
    )
    verified, recommended = seen
    assert recommended == verified | {
        "verdict": {"status": "assessed", "verdict": "supported", "rationale": REASON}
    }
    assert recommendation.finding_refs == (finding.finding.ref,)
    assert finding.excerpt is not None and recommendation.excerpt_refs == (finding.excerpt.ref,)
    assert (ledger.requests_used, ledger.tokens_used) == (2, 50)

    with pytest.raises(ReviewBudgetExhausted, match=r"^review_request_budget_exhausted$"):
        await writer.recommend("server-group", ((finding, assessment),), coverage, budget=budget)
    assert len(seen) == 2
    independent_ledger = InMemoryReviewBudgetLedger(UUID(int=31), limits)
    independent_budget = ReviewBudget(independent_ledger, limits)
    await writer.recommend(
        "server-group", ((finding, assessment),), coverage, budget=independent_budget
    )
    assert (independent_ledger.requests_used, independent_ledger.tokens_used) == (1, 24)
    assert (ledger.requests_used, ledger.tokens_used) == (2, 50)


async def test_budget_denies_writer_output_retry_after_one_request(
    supported: Supported,
    coverage: m.ReviewCoverageSummary,
) -> None:
    limits = ReviewBudgetLimits(max_requests=1)
    ledger = InMemoryReviewBudgetLedger(UUID(int=32), limits)
    budget = ReviewBudget(ledger, limits)
    calls = 0

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        nonlocal calls
        calls += 1
        response = output(info, valid_recommendations()[:1])
        response.usage = RequestUsage(input_tokens=20, output_tokens=10)
        return response

    writer = PydanticAIContextRecommendationWriter(FunctionModel(model), SETTINGS)
    with pytest.raises(ReviewBudgetExhausted, match=r"^review_request_budget_exhausted$"):
        await writer.recommend("server-group", supported, coverage, budget=budget)
    assert calls == ledger.requests_used == 1
    assert ledger.tokens_used == 30


def test_v1_writer_rejects_v2_prompt() -> None:
    with pytest.raises(ValueError, match=r"^unsupported_role_prompt_version$"):
        PydanticAIRecommendationWriter(FunctionModel(unexpected_model), SETTINGS)
