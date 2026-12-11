import asyncio
import json
import logging
from datetime import timedelta
from typing import Literal

import httpx2
import pytest
from pydantic_ai import Tool, UsageLimitUnavailableWarning
from pydantic_ai import models as ai_models
from pydantic_ai.messages import (
    ModelMessage,
    ModelRequest,
    ModelResponse,
    TextPart,
    ToolCallPart,
    ToolReturnPart,
    UserPromptPart,
)
from pydantic_ai.models.function import AgentInfo, FunctionModel
from pydantic_ai.usage import RequestUsage
from test_workflow import RecordingTelemetry, TelemetryStep
from test_workflow import approved_review as approved_review
from test_workflow import review as review

from project_review import models as m
from project_review.application.errors import PermanentRoleError, TransientRoleError
from project_review.application.grouping import group_findings
from project_review.application.ports.telemetry import (
    ModelRequestObservation,
    OutputObservation,
    OutputStage,
    TelemetryProvider,
    TelemetryScope,
    ToolExecutionObservation,
    ToolName,
    ToolValidationOutcome,
)
from project_review.application.workflow import ReviewWorkflow
from project_review.infrastructure.agents import evidence, role_support
from project_review.infrastructure.agents.evidence import PydanticAIEvidenceVerifier
from project_review.infrastructure.agents.providers import open_review_models
from project_review.infrastructure.agents.recommendations import PydanticAIRecommendationWriter
from project_review.infrastructure.agents.role_support import MAX_INPUT_BYTES
from project_review.infrastructure.agents.settings import (
    ReviewModelSettings,
    RoleModelSettings,
)

EVIDENCE = RoleModelSettings(
    provider="openrouter",
    model_id="vendor/model",
    prompt_version=1,
    allowed_endpoints=("approved",),
)
WRITER = RoleModelSettings(provider="education_gateway", model_id="bonsai2-27b", prompt_version=1)
_MARKER = "synthetic-private-marker"


class TracingTelemetry(RecordingTelemetry):
    def __init__(self, fail_at: TelemetryStep | None = None) -> None:
        super().__init__(fail_at)
        self.events: list[
            OutputStage | Literal["model_request", "tool_execution", "tool_validation_error"]
        ] = []
        self.model_requests: list[tuple[m.Role, TelemetryProvider, str]] = []
        self.model_observations: list[ModelRequestObservation] = []
        self.output_observations: list[OutputObservation] = []
        self.tool_executions: list[tuple[m.Role, ToolName]] = []
        self.tool_observations: list[ToolExecutionObservation] = []
        self.tool_validation_errors: list[tuple[m.Role, ToolName, ToolValidationOutcome]] = []

    def model_request(
        self, *, role: m.Role, provider: TelemetryProvider, model_id: m.ModelId
    ) -> TelemetryScope[ModelRequestObservation]:
        self._step("open")
        self.events.append("model_request")
        self.model_requests.append((role, provider, model_id))
        return self._scope(self.model_observations)

    def output(self, *, stage: OutputStage) -> TelemetryScope[OutputObservation]:
        self._step("open")
        self.events.append(stage)
        return self._scope(self.output_observations)

    def tool_execution(
        self, *, role: m.Role, tool: ToolName
    ) -> TelemetryScope[ToolExecutionObservation]:
        self._step("open")
        self.events.append("tool_execution")
        self.tool_executions.append((role, tool))
        return self._scope(self.tool_observations)

    def tool_validation_error(
        self, *, role: m.Role, tool: ToolName, outcome: ToolValidationOutcome
    ) -> None:
        self._step("record")
        self.events.append("tool_validation_error")
        self.tool_validation_errors.append((role, tool, outcome))


@pytest.fixture(autouse=True)
def require_fake_model(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ai_models, "ALLOW_MODEL_REQUESTS", False)


@pytest.fixture
def group(review: m.ReviewInput) -> m.ReviewGroup:
    return next(group for group in group_findings(review.report) if len(group.source_refs) == 2)


def request_parts[Part: (UserPromptPart, ToolReturnPart)](
    messages: list[ModelMessage], kind: type[Part]
) -> list[Part]:
    return [
        part
        for message in messages
        if isinstance(message, ModelRequest)
        for part in message.parts
        if isinstance(part, kind)
    ]


def evidence_output(info: AgentInfo, refs: list[str], **other: object) -> ModelResponse:
    return ModelResponse(
        parts=[
            ToolCallPart(
                info.output_tools[0].name,
                {"verdict": "supported", "rationale": "Static evidence", "finding_refs": refs}
                | other,
            )
        ]
    )


async def test_evidence_tool_is_scoped_to_representatives_and_uses_local_ids(
    group: m.ReviewGroup,
) -> None:
    assert len(group.findings) == 1
    finding = group.findings[0]
    calls = 0

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        nonlocal calls
        calls += 1
        assert info.instructions is not None and "insufficient_evidence" in info.instructions
        assert [tool.name for tool in info.function_tools] == ["get_finding"]
        assert info.function_tools[0].sequential
        assert [tool.name for tool in info.output_tools] == ["submit_evidence_verdict"]
        assert info.model_settings is not None and info.model_settings["max_tokens"] == 2048
        (prompt,) = request_parts(messages, UserPromptPart)
        assert isinstance(prompt.content, str)
        assert json.loads(prompt.content) == {
            "findings": [{"ref": "f1", "severity": finding.severity, "rule_id": finding.rule_id}],
        }
        assert group.group_id not in prompt.content
        if calls == 1:
            return ModelResponse(
                parts=[ToolCallPart("get_finding", {"ref": "f1"})],
                usage=RequestUsage(input_tokens=20, output_tokens=5),
            )
        (tool_return,) = request_parts(messages, ToolReturnPart)
        assert tool_return.content == {
            "rule_id": finding.rule_id,
            "severity": finding.severity,
            "location": {"kind": "file", "path": "main.py", "start_line": None, "end_line": None},
        }
        result = evidence_output(info, ["f1"])
        result.usage = RequestUsage(input_tokens=30, output_tokens=10)
        return result

    telemetry = TracingTelemetry()
    verifier = PydanticAIEvidenceVerifier(
        FunctionModel(model, model_name="vendor/actual"),
        EVIDENCE.model_copy(update={"prompt_version": 2}),
        telemetry=telemetry,
    )
    verdict, provenance = await verifier.verify(group, None)
    assert calls == 2
    assert telemetry.roles == [("evidence_verifier", "openrouter", EVIDENCE.model_id, 1)]
    assert telemetry.model_requests == [("evidence_verifier", "openrouter", EVIDENCE.model_id)] * 2
    assert telemetry.events == [
        "model_request",
        "tool_execution",
        "model_request",
        "validation",
        "processing",
    ]
    assert telemetry.tool_executions == [("evidence_verifier", "get_finding")]
    assert not telemetry.tool_validation_errors
    (tool_observation,) = telemetry.tool_observations
    assert tool_observation.duration_seconds >= 0
    assert tool_observation.model_dump(exclude={"duration_seconds"}) == {"outcome": "ok"}
    assert [
        (obs.outcome, obs.input_tokens, obs.output_tokens) for obs in telemetry.model_observations
    ] == [("completed", 20, 5), ("completed", 30, 10)]
    assert all(obs.duration_seconds >= 0 for obs in telemetry.model_observations)
    (observation,) = telemetry.role_observations
    assert observation.duration_seconds >= 0
    assert observation.model_dump(exclude={"duration_seconds"}) == {
        "outcome": "completed",
        "requests": 2,
        "tool_calls": 1,
        "error_code": None,
    }
    assert (verdict.group_id, verdict.verdict, verdict.finding_refs, verdict.excerpt_refs) == (
        group.group_id,
        "supported",
        (finding.ref,),
        (),
    )
    assert provenance == m.RoleProvenance(
        role="evidence_verifier",
        provider="openrouter",
        prompt_version=1,
        requested_model_id=EVIDENCE.model_id,
        reported_model_id="vendor/actual",
    )


async def test_unknown_tool_ref_cannot_read_other_findings(group: m.ReviewGroup) -> None:
    telemetry = TracingTelemetry()

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        assert not request_parts(messages, ToolReturnPart)
        return ModelResponse(parts=[ToolCallPart("get_finding", {"ref": "f2"})])

    verifier = PydanticAIEvidenceVerifier(FunctionModel(model), EVIDENCE, telemetry=telemetry)
    with pytest.raises(PermanentRoleError, match=r"^review_role_failed$"):
        await verifier.verify(group, None)

    assert telemetry.events == ["model_request", "tool_execution"]
    assert telemetry.tool_executions == [("evidence_verifier", "get_finding")]
    assert [obs.outcome for obs in telemetry.tool_observations] == ["retry_requested"]
    assert not telemetry.tool_validation_errors


async def test_unregistered_tool_name_from_model_is_excluded_from_telemetry(
    group: m.ReviewGroup,
) -> None:
    telemetry = TracingTelemetry()

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(parts=[ToolCallPart(_MARKER, {"ref": "f1"})])

    verifier = PydanticAIEvidenceVerifier(FunctionModel(model), EVIDENCE, telemetry=telemetry)
    with pytest.raises(PermanentRoleError, match=r"^review_role_failed$"):
        await verifier.verify(group, None)

    assert telemetry.events == ["model_request"]
    assert telemetry.tool_executions == telemetry.tool_validation_errors == []


@pytest.mark.parametrize("fault", ["invalid_arguments", "error", "cancelled"])
async def test_excerpt_tool_records_validation_and_execution_faults_separately(
    group: m.ReviewGroup, fault: Literal["invalid_arguments", "error", "cancelled"]
) -> None:
    telemetry = TracingTelemetry()
    failure = asyncio.CancelledError(_MARKER) if fault == "cancelled" else RuntimeError(_MARKER)
    reads = 0

    class Access:
        async def read_excerpt(self, ref: str, start_line: int, end_line: int) -> m.SourceExcerpt:
            nonlocal reads
            reads += 1
            raise failure

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        assert all(tool.sequential for tool in info.function_tools)
        assert {tool.name for tool in info.function_tools} == {"get_finding", "read_excerpt"}
        start = _MARKER if fault == "invalid_arguments" else 3
        return ModelResponse(
            parts=[ToolCallPart("read_excerpt", {"ref": "f1", "start_line": start, "end_line": 3})]
        )

    function_model = FunctionModel(model)
    verifier = PydanticAIEvidenceVerifier(
        function_model, EVIDENCE, excerpt_model=function_model, telemetry=telemetry
    )
    if fault == "invalid_arguments":
        with pytest.raises(PermanentRoleError, match=r"^review_role_failed$"):
            await verifier.verify(group, Access())
        assert reads == 0
        assert telemetry.events == ["model_request", "tool_validation_error"]
        assert telemetry.tool_validation_errors == [("evidence_verifier", "read_excerpt", fault)]
        assert telemetry.tool_executions == telemetry.tool_observations == []
    else:
        with pytest.raises(type(failure)) as caught:
            await verifier.verify(group, Access())
        assert caught.value is failure
        assert reads == 1
        assert telemetry.events == ["model_request", "tool_execution"]
        assert telemetry.tool_executions == [("evidence_verifier", "read_excerpt")]
        (observation,) = telemetry.tool_observations
        assert observation.model_dump(exclude={"duration_seconds"}) == {"outcome": fault}
        assert not telemetry.tool_validation_errors


async def test_additional_tool_uses_same_registration_and_execution_scope() -> None:
    telemetry = TracingTelemetry()
    received: list[str] = []

    async def synthetic_tool(value: str) -> str:
        received.append(value)
        return f"{_MARKER}-result"

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        assert [tool.name for tool in info.function_tools] == ["get_finding", "synthetic_tool"]
        returns = request_parts(messages, ToolReturnPart)
        if not returns:
            return ModelResponse(
                parts=[
                    ToolCallPart(
                        "synthetic_tool", {"value": f"{_MARKER}-arg"}, f"{_MARKER}-call-id"
                    )
                ]
            )
        (tool_return,) = returns
        assert tool_return.content == f"{_MARKER}-result"
        return evidence_output(info, ["f1"])

    agent = evidence._agent(
        FunctionModel(model),
        EVIDENCE,
        evidence._Verdict,
        telemetry,
        extra_tools=(Tool(synthetic_tool, sequential=True),),
    )
    result = await agent.run("synthetic test", deps=evidence._EvidenceDeps({}, None))

    assert result.output.verdict == "supported"
    assert received == [f"{_MARKER}-arg"]
    assert telemetry.tool_executions == [("evidence_verifier", "synthetic_tool")]
    (observation,) = telemetry.tool_observations
    assert observation.model_dump(exclude={"duration_seconds"}) == {"outcome": "ok"}
    assert _MARKER not in observation.model_dump_json()


@pytest.mark.parametrize(
    "invalid",
    [
        {"finding_refs": ["f99"]},
        {"finding_refs": ["f1", "f1"]},
        {"finding_refs": []},
        {"group_id": "model-selected"},
        {"rationale": "x" * 1501},
        {"verdict": "maybe"},
    ],
)
async def test_invalid_output_exhausts_one_retry(
    group: m.ReviewGroup, invalid: dict[str, object]
) -> None:
    calls = 0
    telemetry = TracingTelemetry()

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        nonlocal calls
        calls += 1
        if calls == 2:
            assert any(
                part.outcome == "retried" for part in request_parts(messages, ToolReturnPart)
            )
        return evidence_output(info, ["f1"], **invalid)

    with pytest.raises(PermanentRoleError, match=r"^review_role_failed$"):
        await PydanticAIEvidenceVerifier(
            FunctionModel(model), EVIDENCE, telemetry=telemetry
        ).verify(group, None)
    assert calls == 2
    assert len(telemetry.model_observations) == 2
    assert telemetry.output_observations[-1].outcome == "retry_requested"
    assert telemetry.events[-1] in ("validation", "processing")


@pytest.mark.parametrize("rejected_stage", ["validation", "processing"])
async def test_output_retry_is_followed_by_a_new_model_request_and_success(
    group: m.ReviewGroup, rejected_stage: OutputStage
) -> None:
    telemetry = TracingTelemetry()
    calls = 0

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        nonlocal calls
        calls += 1
        if calls == 1:
            if rejected_stage == "validation":
                return evidence_output(info, ["f1"], verdict=_MARKER)
            return evidence_output(info, ["f2"], rationale=_MARKER)
        assert any(part.outcome == "retried" for part in request_parts(messages, ToolReturnPart))
        return evidence_output(info, ["f1"])

    verifier = PydanticAIEvidenceVerifier(FunctionModel(model), EVIDENCE, telemetry=telemetry)
    verdict, _ = await verifier.verify(group, None)

    assert verdict.finding_refs == (group.findings[0].ref,)
    assert calls == len(telemetry.model_observations) == 2
    first_stages = (
        ["validation"] if rejected_stage == "validation" else ["validation", "processing"]
    )
    assert telemetry.events == [
        "model_request",
        *first_stages,
        "model_request",
        "validation",
        "processing",
    ]
    first_outcomes = ["completed"] if rejected_stage == "processing" else []
    assert [obs.outcome for obs in telemetry.output_observations] == [
        *first_outcomes,
        "retry_requested",
        "completed",
        "completed",
    ]
    for obs in telemetry.output_observations:
        assert obs.duration_seconds >= 0
        assert obs.model_dump() == {
            "duration_seconds": obs.duration_seconds,
            "outcome": obs.outcome,
        }


async def test_validated_retry_can_return_insufficient_and_skip_writer(
    review: m.ReviewInput,
) -> None:
    calls = 0

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        nonlocal calls
        calls += 1
        if calls == 1:
            return ModelResponse(parts=[TextPart("unstructured")])
        return evidence_output(info, ["f1"], verdict="insufficient_evidence")

    async def unexpected(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        pytest.fail("Recommendation writer must only run for supported verdicts.")

    verifier = PydanticAIEvidenceVerifier(FunctionModel(model, model_name="invalid id"), EVIDENCE)
    writer = PydanticAIRecommendationWriter(FunctionModel(unexpected), WRITER)
    result = await ReviewWorkflow(verifier, writer, max_groups=1).run(review)
    assert calls == 2
    assert result.verdicts[0].verdict == "insufficient_evidence"
    assert result.recommendations == ()
    assert result.role_provenance[0].reported_model_id is None


async def test_writer_gets_all_citations_and_partial_config_without_read_tools(
    group: m.ReviewGroup,
    review: m.ReviewInput,
) -> None:
    findings = review.report.executions[0].findings[:2]
    verdict = m.EvidenceVerdict(
        group_id=group.group_id,
        verdict="supported",
        rationale="Verified",
        finding_refs=tuple(finding.ref for finding in findings),
    )

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        assert info.instructions is not None and "defensive fix" in info.instructions
        assert info.function_tools == []
        (tool,) = info.output_tools
        assert tool.name == "submit_recommendation"
        (prompt,) = request_parts(messages, UserPromptPart)
        assert isinstance(prompt.content, str)
        assert all(str(finding.ref.finding_id) not in prompt.content for finding in findings)
        assert str(review.report.scan.snapshot_id) not in prompt.content
        data = json.loads(prompt.content)
        assert data["verdict"] == {"verdict": "supported", "rationale": "Verified"}
        assert [item["ref"] for item in data["findings"]] == ["f1", "f2"]
        assert all("context" not in item for item in data["findings"])
        coverage = data["coverage"]
        assert coverage["outcome"] == "partial"
        assert coverage["omissions"][0]["reason_code"] == "image_missing"
        config = coverage["executions"][1]
        assert config["outcome"] == "partial" and config["analyzer_key"] == "trivy-config"
        assert config["reason_code"] == "inline_suppressions_unobservable"
        assert config["coverage"]["expected"] == config["coverage"]["checked"] == 1
        assert config["coverage"]["limitations"] == ["inline_suppressions_unobservable"]
        assert "execution_id" not in config and "target_id" not in config
        return ModelResponse(
            parts=[
                ToolCallPart(
                    tool.name,
                    {
                        "priority": "high",
                        "action": "Correct the configuration",
                        "rationale": "The finding is supported",
                        "finding_refs": ["f2"],
                    },
                )
            ]
        )

    writer = PydanticAIRecommendationWriter(FunctionModel(model, model_name="observed"), WRITER)
    recommendation, provenance = await writer.recommend(
        verdict,
        findings,
        m.ReviewCoverageSummary.from_report(review.report),
    )
    assert recommendation.group_id == verdict.group_id
    assert recommendation.finding_refs == (findings[1].ref,)
    assert provenance == m.RoleProvenance(
        role="recommendation_writer",
        provider="education_gateway",
        prompt_version=1,
        requested_model_id=WRITER.model_id,
        reported_model_id="observed",
    )


async def test_roles_fit_whole_context_blocks_in_ref_order(
    review: m.ReviewInput, monkeypatch: pytest.MonkeyPatch
) -> None:
    contexts = (
        m.FindingContext(
            origin="rule_bundle",
            title="Title",
            description="Rule\n" + "界" * 600,
            remediation="Fix",
        ),
        m.FindingContext(origin="scanner_rule", description="界" * 1000),
        m.FindingContext(origin="scanner_advisory", description="界" * 500),
        m.FindingContext(origin="scanner_rule", title="Final rule"),
    )
    findings = tuple(
        finding.model_copy(update={"context": context})
        for finding, context in zip(review.report.executions[0].findings[:4], contexts, strict=True)
    )
    group = m.ReviewGroup(
        group_id="g1", findings=findings, source_refs=tuple(finding.ref for finding in findings)
    )
    base = [
        {
            "rule_id": finding.rule_id,
            "severity": finding.severity,
            "location": finding.location.model_dump(),
        }
        for finding in findings
    ]
    refs = ["f1", "f2", "f3", "f4"]
    expected_tools = [
        item if ref == "f2" else item | {"context": context.model_dump()}
        for ref, item, context in zip(refs, base, contexts, strict=True)
    ]
    # f2 fits alone but not after f1. Together f1, f3 and f4 use the exact verifier budget.
    budget = len(json.dumps({"findings": expected_tools}, ensure_ascii=True, separators=(",", ":")))
    monkeypatch.setattr(role_support, "MAX_INPUT_BYTES", budget)

    async def verify(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        returns = request_parts(messages, ToolReturnPart)
        if not returns:
            return ModelResponse(parts=[ToolCallPart("get_finding", {"ref": ref}) for ref in refs])
        assert [part.content for part in returns] == expected_tools
        return evidence_output(info, refs)

    async def write(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        (prompt,) = request_parts(messages, UserPromptPart)
        assert isinstance(prompt.content, str) and len(prompt.content.encode()) <= budget
        data = json.loads(prompt.content)
        assert data["verdict"]["rationale"] == "Static evidence"
        assert data["coverage"]["executions"]
        assert data["findings"] == [
            {"ref": ref} | (base[index] if ref == "f3" else expected_tools[index])
            for index, ref in enumerate(refs)
        ]
        return ModelResponse(
            parts=[
                ToolCallPart(
                    info.output_tools[0].name,
                    {
                        "priority": "low",
                        "action": "Check the setting",
                        "rationale": "Supported",
                        "finding_refs": refs,
                    },
                )
            ]
        )

    verdict, _ = await PydanticAIEvidenceVerifier(FunctionModel(verify), EVIDENCE).verify(
        group, None
    )
    result, _ = await PydanticAIRecommendationWriter(FunctionModel(write), WRITER).recommend(
        verdict, findings, m.ReviewCoverageSummary.from_report(review.report)
    )
    assert result.finding_refs == group.source_refs


@pytest.mark.parametrize("scenario", ["input", "tokens", "tools"])
async def test_evidence_budget_rejects_without_truncating(
    group: m.ReviewGroup,
    scenario: str,
) -> None:
    if scenario == "input":
        finding = group.findings[0].model_copy(update={"rule_id": "x" * MAX_INPUT_BYTES})
        group = group.model_copy(update={"findings": (finding,)})
    calls = 0

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        nonlocal calls
        calls += 1
        if scenario == "tokens":
            result = evidence_output(info, ["f1"])
            result.usage = RequestUsage(input_tokens=32_001)
            return result
        return ModelResponse(parts=[ToolCallPart("get_finding", {"ref": "f1"}) for _ in range(5)])

    with pytest.raises(PermanentRoleError) as exc:
        await PydanticAIEvidenceVerifier(FunctionModel(model), EVIDENCE).verify(group, None)
    if scenario == "input":
        assert str(exc.value) == "review_role_input_too_large"
    assert calls == {"input": 0, "tokens": 1, "tools": 1}[scenario]


async def test_writer_rejects_oversize_or_incomplete_citations(
    group: m.ReviewGroup,
    review: m.ReviewInput,
) -> None:
    finding = group.findings[0]
    verdict = m.EvidenceVerdict(
        group_id=group.group_id,
        verdict="supported",
        rationale="Verified",
        finding_refs=(finding.ref,),
    )

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        pytest.fail("Invalid packages must be rejected before the request.")

    writer = PydanticAIRecommendationWriter(FunctionModel(model), WRITER)
    summary = m.ReviewCoverageSummary.from_report(review.report)
    oversized = finding.model_copy(update={"rule_id": "x" * MAX_INPUT_BYTES})
    with pytest.raises(PermanentRoleError, match=r"^review_role_failed$"):
        await writer.recommend(verdict, (), summary)
    with pytest.raises(PermanentRoleError, match=r"^review_role_input_too_large$"):
        await writer.recommend(verdict, (oversized,), summary)


@pytest.mark.parametrize(
    "status,header,expected,delay",
    [
        (429, "31", TransientRoleError, 31),
        (429, "1000", TransientRoleError, 300),
        (429, "invalid", TransientRoleError, None),
        (503, None, TransientRoleError, None),
        (401, None, PermanentRoleError, None),
        (403, None, PermanentRoleError, None),
        (200, None, PermanentRoleError, None),
        (0, None, TransientRoleError, None),
    ],
)
async def test_transport_failure_is_typed_and_does_not_log_raw_data(
    group: m.ReviewGroup,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    status: int,
    header: str | None,
    expected: type[TransientRoleError | PermanentRoleError],
    delay: int | None,
) -> None:
    monkeypatch.setenv("EDUCATION_GATEWAY_API_KEY", _MARKER)
    caplog.set_level(logging.DEBUG)
    calls = 0
    telemetry = TracingTelemetry()

    def send(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        calls += 1
        assert request.url.path == "/v1/chat/completions"
        if status == 0:
            raise httpx2.ReadTimeout(_MARKER)
        headers = {"Retry-After": header} if header is not None else {}
        return httpx2.Response(status, json={"error": {"message": _MARKER}}, headers=headers)

    with ai_models.override_allow_model_requests(True):
        async with open_review_models(
            ReviewModelSettings(evidence=WRITER, recommendations=WRITER),
            transports={"education_gateway": httpx2.MockTransport(send)},
        ) as models:
            verifier = PydanticAIEvidenceVerifier(models.evidence, WRITER, telemetry=telemetry)
            with pytest.raises(expected) as caught:
                await verifier.verify(group, None)
    assert calls == len(telemetry.model_observations) == 1
    assert telemetry.events == ["model_request"]
    assert telemetry.model_requests == [("evidence_verifier", WRITER.provider, WRITER.model_id)]
    (request,) = telemetry.model_observations
    assert request.outcome == "failed"
    assert request.input_tokens is request.output_tokens is None
    assert _MARKER not in request.model_dump_json()
    assert _MARKER not in caplog.text and _MARKER not in str(caught.value)
    assert caught.value.__cause__ is caught.value.__context__ is None
    (observation,) = telemetry.role_observations
    assert observation.outcome == "failed"
    assert observation.requests is observation.tool_calls is None
    assert _MARKER not in observation.model_dump_json()
    if isinstance(caught.value, TransientRoleError):
        assert caught.value.retry_after == (timedelta(seconds=delay) if delay is not None else None)
        assert observation.error_code == "review_role_unavailable"
        assert request.error_code == "model_unavailable"
    else:
        assert observation.error_code == "review_role_failed"
        assert request.error_code == "model_request_failed"


async def test_cancellation_reaches_callers(group: m.ReviewGroup) -> None:
    failure = asyncio.CancelledError(_MARKER)
    telemetry = TracingTelemetry(fail_at="close")

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        raise failure

    verifier = PydanticAIEvidenceVerifier(FunctionModel(model), EVIDENCE, telemetry=telemetry)
    with pytest.raises(asyncio.CancelledError) as caught:
        await verifier.verify(group, None)
    assert caught.value is failure
    assert telemetry.steps == [
        "open",
        "enter",
        "open",
        "enter",
        "record",
        "close",
        "record",
        "close",
    ]
    assert telemetry.events == ["model_request"]
    (request,) = telemetry.model_observations
    assert request.outcome == "cancelled" and request.error_code is None
    assert request.input_tokens is request.output_tokens is None
    (observation,) = telemetry.role_observations
    assert observation.outcome == "cancelled" and observation.error_code is None
    assert observation.requests is observation.tool_calls is None
    assert _MARKER not in observation.model_dump_json()


async def test_successful_request_with_unmeasured_usage_leaves_tokens_empty(
    group: m.ReviewGroup,
) -> None:
    telemetry = TracingTelemetry()

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        result = evidence_output(info, ["f1"])
        result.usage = RequestUsage(unmeasured_requests=1)
        return result

    verifier = PydanticAIEvidenceVerifier(FunctionModel(model), EVIDENCE, telemetry=telemetry)
    with pytest.warns(UsageLimitUnavailableWarning):
        await verifier.verify(group, None)
    (request,) = telemetry.model_observations
    assert request.outcome == "completed"
    assert request.input_tokens is request.output_tokens is None


@pytest.mark.parametrize("fail_at", ["open", "enter", "record", "close"])
async def test_observer_failure_preserves_role_result(
    group: m.ReviewGroup, fail_at: TelemetryStep
) -> None:
    telemetry = TracingTelemetry(fail_at)

    async def model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        if not request_parts(messages, ToolReturnPart):
            return ModelResponse(parts=[ToolCallPart("get_finding", {"ref": "f1"})])
        return evidence_output(info, ["f1"])

    verifier = PydanticAIEvidenceVerifier(FunctionModel(model), EVIDENCE, telemetry=telemetry)
    assert await verifier.verify(group, None) == await PydanticAIEvidenceVerifier(
        FunctionModel(model), EVIDENCE
    ).verify(group, None)
    assert fail_at in telemetry.steps


@pytest.mark.parametrize("citation", ["e1", "e2"])
async def test_only_verifier_receives_excerpt_and_only_issued_citations_are_accepted(
    approved_review: m.ReviewInput,
    caplog: pytest.LogCaptureFixture,
    citation: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    caplog.set_level(logging.DEBUG)
    monkeypatch.setenv("OPENROUTER_API_KEY", "synthetic-router")
    verifier_settings = EVIDENCE.model_copy(
        update={"allowed_endpoints": ("host/fp8/us", "other-host")}
    )
    writer_settings = EVIDENCE.model_copy(
        update={"model_id": "vendor/writer", "allowed_endpoints": ("writer-host",)}
    )
    requests: list[tuple[str, bool]] = []
    telemetry = TracingTelemetry()

    class Reader:
        async def read_excerpt(self, scan: m.ScanRef, ref: m.ExcerptRef) -> m.SourceExcerpt:
            return m.SourceExcerpt(ref=ref, text=_MARKER)

    def send(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        model = body["model"]
        assert str(request.url) == "https://openrouter.ai/api/v1/chat/completions"
        requests.append((model, _MARKER.encode() in request.content))
        tools = {tool["function"]["name"] for tool in body["tools"]}
        if model == verifier_settings.model_id:
            assert body["provider"] == {
                "zdr": True,
                "data_collection": "deny",
                "require_parameters": True,
                "only": list(verifier_settings.allowed_endpoints),
                "allow_fallbacks": False,
            }
            assert tools == {"get_finding", "read_excerpt", "submit_evidence_verdict"}
            if len(requests) == 1:
                name = "read_excerpt"
                args = {"ref": "f1", "start_line": 3, "end_line": 3}
            else:
                name = "submit_evidence_verdict"
                args = {
                    "verdict": "supported",
                    "rationale_code": "evidence_supports",
                    "finding_refs": ["f1"],
                    "excerpt_refs": [citation],
                }
        else:
            assert model == writer_settings.model_id
            assert body["provider"] == {
                "data_collection": "deny",
                "require_parameters": True,
                "only": list(writer_settings.allowed_endpoints),
                "allow_fallbacks": False,
            }
            assert tools == {"submit_recommendation"}
            name = "submit_recommendation"
            args = {
                "priority": "low",
                "action": "Review the finding",
                "rationale": "Verified",
                "finding_refs": ["f1"],
            }
        tool_call = {
            "id": f"call-{len(requests)}",
            "type": "function",
            "function": {"name": name, "arguments": json.dumps(args)},
        }
        input_tokens, output_tokens = 50 + len(requests), 30 + 2 * len(requests)
        return httpx2.Response(
            200,
            json={
                "id": "synthetic",
                "created": 1,
                "object": "chat.completion",
                "model": model,
                "provider": body["provider"]["only"][0],
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "tool_calls",
                        "message": {"role": "assistant", "tool_calls": [tool_call]},
                    }
                ],
                "usage": {
                    "prompt_tokens": input_tokens,
                    "completion_tokens": output_tokens,
                    "total_tokens": input_tokens + output_tokens,
                },
            },
        )

    with ai_models.override_allow_model_requests(True):
        async with open_review_models(
            ReviewModelSettings(evidence=verifier_settings, recommendations=writer_settings),
            transports={"openrouter": httpx2.MockTransport(send)},
        ) as models:
            workflow = ReviewWorkflow(
                PydanticAIEvidenceVerifier(
                    models.evidence,
                    verifier_settings,
                    excerpt_model=models.excerpt_evidence,
                    telemetry=telemetry,
                ),
                PydanticAIRecommendationWriter(
                    models.recommendations, writer_settings, telemetry=telemetry
                ),
                1,
                Reader(),
            )
            if citation == "e2":
                with pytest.raises(PermanentRoleError):
                    await workflow.run(approved_review)
                assert requests == [
                    (verifier_settings.model_id, False),
                    (verifier_settings.model_id, True),
                    (verifier_settings.model_id, True),
                ]
            else:
                result = await workflow.run(approved_review)
                assert requests == [
                    (verifier_settings.model_id, False),
                    (verifier_settings.model_id, True),
                    (writer_settings.model_id, False),
                ]
                assert result.role_provenance[0].prompt_version == 2
                assert result.role_provenance[1].prompt_version == 1
                (verdict,) = result.verdicts
                assert verdict.excerpt_refs[0].finding_ref == verdict.finding_refs[0]
                assert verdict.rationale == "The cited evidence supports the finding."
                assert _MARKER not in result.model_dump_json()
    assert telemetry.roles[0] == ("evidence_verifier", "openrouter", verifier_settings.model_id, 2)
    assert len(requests) == len(telemetry.model_observations) == 3
    assert [model_id for _, _, model_id in telemetry.model_requests] == [
        model_id for model_id, _ in requests
    ]
    tokens = [(obs.input_tokens, obs.output_tokens) for obs in telemetry.model_observations]
    assert tokens == [(51, 32), (52, 34), (53, 36)]
    assert sum(obs.input_tokens or 0 for obs in telemetry.model_observations) == 156
    assert sum(obs.output_tokens or 0 for obs in telemetry.model_observations) == 102
    assert telemetry.events == [
        "model_request",
        "tool_execution",
        "model_request",
        "validation",
        "processing",
        "model_request",
        "validation",
        "processing",
    ]
    assert telemetry.tool_executions == [("evidence_verifier", "read_excerpt")]
    assert [obs.outcome for obs in telemetry.tool_observations] == ["ok"]
    assert not telemetry.tool_validation_errors
    if citation == "e1":
        assert telemetry.roles[1:] == [
            ("recommendation_writer", "openrouter", writer_settings.model_id, 1)
        ]
        assert [(obs.requests, obs.tool_calls) for obs in telemetry.role_observations] == [
            (2, 1),
            (1, 0),
        ]
    assert all(
        _MARKER not in obs.model_dump_json()
        for obs in (
            *telemetry.role_observations,
            *telemetry.model_observations,
            *telemetry.output_observations,
            *telemetry.tool_observations,
        )
    )
    assert _MARKER not in caplog.text


@pytest.mark.parametrize("defect", ["uncited", "free_text", "unknown_code", "inconsistent_code"])
async def test_approved_output_rejects_unlinked_citations_and_free_rationale(
    approved_review: m.ReviewInput, defect: str
) -> None:
    first, second, *_ = approved_review.report.executions[0].findings
    group = m.ReviewGroup(
        group_id="group", findings=(first, second), source_refs=(first.ref, second.ref)
    )

    class Access:
        async def read_excerpt(self, ref: str, start_line: int, end_line: int) -> m.SourceExcerpt:
            assert isinstance(first.location, m.FileLocation)
            return m.SourceExcerpt(
                ref=m.ExcerptRef(
                    finding_ref=first.ref,
                    path=first.location.path,
                    start_line=start_line,
                    end_line=end_line,
                ),
                text=_MARKER,
            )

    async def verify(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        if not request_parts(messages, ToolReturnPart):
            return ModelResponse(
                parts=[ToolCallPart("read_excerpt", {"ref": "f1", "start_line": 3, "end_line": 3})]
            )
        changes = {
            "uncited": {"finding_refs": ["f2"]},
            "free_text": {"rationale": _MARKER},
            "unknown_code": {"rationale_code": _MARKER},
            "inconsistent_code": {"rationale_code": "evidence_contradicts"},
        }
        args = {
            "verdict": "supported",
            "rationale_code": "evidence_supports",
            "finding_refs": ["f1"],
            "excerpt_refs": ["e1"],
        }
        return ModelResponse(
            parts=[ToolCallPart(info.output_tools[0].name, args | changes[defect])]
        )

    with pytest.raises(PermanentRoleError):
        model = FunctionModel(verify)
        await PydanticAIEvidenceVerifier(model, EVIDENCE, excerpt_model=model).verify(
            group, Access()
        )


async def test_unavailable_range_allows_insufficient_evidence_without_writer(
    approved_review: m.ReviewInput,
) -> None:
    telemetry = TracingTelemetry()

    class Reader:
        async def read_excerpt(self, scan: m.ScanRef, ref: m.ExcerptRef) -> m.SourceExcerpt | None:
            pytest.fail("out-of-range request reached the reader")

    async def verify(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        returns = request_parts(messages, ToolReturnPart)
        if not returns:
            return ModelResponse(
                parts=[ToolCallPart("read_excerpt", {"ref": "f1", "start_line": 2, "end_line": 3})]
            )
        assert returns[0].content == {"status": "excerpt_unavailable"}
        return ModelResponse(
            parts=[
                ToolCallPart(
                    info.output_tools[0].name,
                    {
                        "verdict": "insufficient_evidence",
                        "rationale_code": "evidence_inconclusive",
                        "finding_refs": ["f1"],
                        "excerpt_refs": [],
                    },
                )
            ]
        )

    async def write(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        pytest.fail("unexpected writer call")

    model = FunctionModel(verify)
    result = await ReviewWorkflow(
        PydanticAIEvidenceVerifier(model, EVIDENCE, excerpt_model=model, telemetry=telemetry),
        PydanticAIRecommendationWriter(FunctionModel(write), WRITER),
        1,
        Reader(),
    ).run(approved_review)
    assert result.verdicts[0].verdict == "insufficient_evidence"
    assert result.verdicts[0].excerpt_refs == ()
    assert telemetry.tool_executions == [("evidence_verifier", "read_excerpt")]
    (observation,) = telemetry.tool_observations
    assert observation.model_dump(exclude={"duration_seconds"}) == {"outcome": "unavailable"}


@pytest.mark.parametrize(
    ("outcome", "origin", "description"),
    [
        (
            "completed",
            "rule_bundle",
            "Uncovered a GitHub Personal Access Token, potentially leading to unauthorized "
            "repository access and sensitive content exposure.",
        ),
        ("completed", "rule_bundle", None),
        ("partial", "scanner_rule", _MARKER),
        ("partial", "scanner_advisory", _MARKER),
        ("failed", "rule_bundle", None),
    ],
)
async def test_pilot_roles_share_minimal_native_finding_projection(
    review: m.ReviewInput,
    outcome: str,
    origin: Literal["rule_bundle", "scanner_rule", "scanner_advisory"],
    description: str | None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    fingerprint = "hmac-sha256:synthetic:" + "a" * 64
    fixture_value = "synthetic-secret-value"
    source_line = f"synthetic_fixture_token = {fixture_value!r}"
    location = m.FileLocation(path="src/main.py", start_line=3, end_line=3)
    ordinary, native = review.report.executions
    ordinary_finding = ordinary.findings[0].model_copy(
        update={"rule_id": "github-pat", "location": location}
    )
    native_finding = ordinary_finding.model_copy(
        update={
            "ref": ordinary_finding.ref.model_copy(
                update={"execution_id": native.execution_id, "result_id": native.result_id}
            ),
            "status": "rule_match_not_validated",
            "context": m.FindingContext(
                origin=origin, title=_MARKER, description=description, remediation=_MARKER
            ),
        }
    )
    checked = {"completed": 2, "partial": 1, "failed": 0}[outcome]
    reasons = () if outcome == "completed" else ("backend_error",)
    native = m.ReviewExecution.model_validate(
        native.model_dump()
        | {
            "analyzer_key": "secret.betterleaks.v1",
            "outcome": outcome,
            "reason_code": next(iter(reasons), None),
            "coverage": m.Coverage(
                unit="file",
                expected=2,
                checked=checked,
                failed=2 - checked,
                skipped=0,
                reason_codes=reasons,
            ),
            "findings": (native_finding,) if checked else (),
        }
    )
    ordinary = ordinary.model_copy(update={"findings": (ordinary_finding,)})
    report = review.report.model_copy(
        update={
            "scan": review.report.scan.model_copy(update={"profile_id": "project-pilot"}),
            "executions": (ordinary, native),
        }
    )

    reads: list[m.ExcerptRef] = []
    verifier_inputs: list[bool] = []
    writer_inputs: list[bool] = []

    class Reader:
        async def read_excerpt(self, scan: m.ScanRef, ref: m.ExcerptRef) -> m.SourceExcerpt:
            reads.append(ref)
            return m.SourceExcerpt(ref=ref, text=f"{source_line}\n# {fingerprint}")

    def check_private(text: str, surface: str) -> None:
        if any(value in text for value in (source_line, fixture_value, fingerprint, _MARKER)):
            pytest.fail(f"Private content in {surface}.", pytrace=False)

    def finding_metadata(is_native: bool) -> dict[str, object]:
        if is_native:
            metadata: dict[str, object] = {
                "rule_id": "github-pat",
                "severity": "unknown",
                "status": "rule_match_not_validated",
            }
            if origin == "rule_bundle" and description is not None:
                metadata["context"] = {"origin": origin, "description": description}
            return metadata
        return {
            "rule_id": "github-pat",
            "severity": ordinary_finding.severity,
            "location": location.model_dump(),
        }

    async def verify(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        check_private(repr(messages), "verifier request")
        assert [tool.name for tool in info.function_tools] == ["get_finding"]
        (prompt,) = request_parts(messages, UserPromptPart)
        assert isinstance(prompt.content, str)
        (summary,) = json.loads(prompt.content)["findings"]
        expected = finding_metadata("status" in summary)
        assert summary == {"ref": "f1"} | {
            key: value for key, value in expected.items() if key not in {"location", "context"}
        }
        returns = request_parts(messages, ToolReturnPart)
        if not returns:
            return ModelResponse(parts=[ToolCallPart("get_finding", {"ref": "f1"})])
        (tool_return,) = returns
        assert tool_return.content == expected
        verifier_inputs.append("status" in summary)
        return evidence_output(info, ["f1"])

    async def recommend(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        check_private(repr(messages), "writer request")
        assert info.function_tools == []
        (prompt,) = request_parts(messages, UserPromptPart)
        assert isinstance(prompt.content, str)
        data = json.loads(prompt.content)
        (item,) = data["findings"]
        writer_inputs.append("status" in item)
        assert item == {"ref": "f1"} | finding_metadata("status" in item)
        assert data["coverage"]["executions"][1]["coverage"]["checked"] == checked
        return ModelResponse(
            parts=[
                ToolCallPart(
                    info.output_tools[0].name,
                    {
                        "priority": "low",
                        "action": "Check the reported rule match",
                        "rationale": "Synthetic recommendation",
                        "finding_refs": ["f1"],
                    },
                )
            ]
        )

    telemetry = TracingTelemetry()
    verifier = PydanticAIEvidenceVerifier(
        FunctionModel(verify), EVIDENCE, excerpt_model=FunctionModel(verify), telemetry=telemetry
    )
    writer = PydanticAIRecommendationWriter(FunctionModel(recommend), WRITER, telemetry=telemetry)
    result = await ReviewWorkflow(verifier, writer, 2, Reader()).run(
        review.model_copy(update={"report": report, "data_mode": "metadata_only"})
    )
    expected_projections = [False, True] if checked else [False]
    assert sorted(verifier_inputs) == sorted(writer_inputs) == expected_projections
    assert not reads
    assert telemetry.tool_executions == [("evidence_verifier", "get_finding")] * len(
        expected_projections
    )
    assert all(obs.outcome == "ok" for obs in telemetry.tool_observations)
    expected_refs = {
        finding.ref for execution in report.executions for finding in execution.findings
    }
    assert {ref for verdict in result.verdicts for ref in verdict.finding_refs} == expected_refs
    assert {ref for item in result.recommendations for ref in item.finding_refs} == expected_refs
    assert all(not verdict.excerpt_refs for verdict in result.verdicts)
    assert result.coverage_summary == m.ReviewCoverageSummary.from_report(report)
    check_private(result.model_dump_json(), "review result")
    check_private(caplog.text, "logs")
