import json
from asyncio import CancelledError
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta
from math import isfinite
from time import monotonic
from typing import Annotated, Self

import httpx2
from pydantic import Field, JsonValue, StringConstraints, TypeAdapter, ValidationError
from pydantic_ai import Agent, AgentRunResult, ModelRetry
from pydantic_ai.exceptions import AgentRunError, ModelConnectionError, ModelHTTPError, UserError
from pydantic_ai.usage import UsageLimits

from project_review.application.budget import ReviewBudget, ReviewBudgetExhausted
from project_review.application.context import PreparedFinding
from project_review.application.errors import PermanentRoleError, TransientRoleError
from project_review.application.ports.telemetry import (
    NoOpReviewTelemetry,
    ReviewTelemetry,
    RoleErrorCode,
    RoleObservation,
    ScopeOutcome,
    observe,
)
from project_review.application.role_inputs import MAX_FINDINGS, MAX_INPUT_BYTES, EvidenceInput
from project_review.models import (
    FileLocation,
    FindingRef,
    ModelId,
    PackageLocation,
    ReviewFinding,
    Role,
    RoleProvenance,
)

from .settings import RoleModelSettings

LocalRef = Annotated[str, Field(pattern=r"^f[1-9][0-9]?$")]
LocalRefs = Annotated[list[LocalRef], Field(min_length=1, max_length=MAX_FINDINGS)]
Rationale = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1500)]
_REPORTED_MODEL = TypeAdapter(Annotated[ModelId, Field(max_length=200)])


@dataclass(frozen=True)
class ScopedFinding:
    ref: FindingRef
    metadata: dict[str, JsonValue]


@dataclass
class ContextRoleDeps:
    evidence: EvidenceInput
    source_lines: frozenset[str] = field(repr=False)
    budget: ReviewBudget
    charged_tokens: int | None = None

    @classmethod
    def from_findings(
        cls, evidence: EvidenceInput, findings: tuple[PreparedFinding, ...], *, budget: ReviewBudget
    ) -> Self:
        source_lines = frozenset(
            line
            for item in findings
            if item.excerpt is not None
            for raw_line in item.excerpt.text.split("\n")
            if len(line := raw_line.strip()) >= 16
        )
        return cls(evidence, source_lines, budget)

    def quotes_source(self, text: str) -> bool:
        return "```" in text or "~~~" in text or any(line in text for line in self.source_lines)


def project_findings(
    findings: tuple[ReviewFinding, ...],
    payload: Callable[[dict[str, ScopedFinding]], dict[str, JsonValue]],
) -> tuple[dict[str, ScopedFinding], str]:
    if len(findings) > MAX_FINDINGS:
        raise PermanentRoleError("review_role_input_too_large")
    if len({finding.ref for finding in findings}) != len(findings):
        raise PermanentRoleError()
    scoped = {
        f"f{index}": ScopedFinding(finding.ref, _finding_metadata(finding))
        for index, finding in enumerate(findings, start=1)
    }
    message = metadata_message(payload(scoped))
    for finding, item in zip(findings, scoped.values(), strict=True):
        context = _finding_context(finding)
        if context is None:
            continue
        item.metadata["context"] = context
        candidate = _serialize_metadata(payload(scoped))
        if len(candidate) <= MAX_INPUT_BYTES:
            message = candidate
        else:
            del item.metadata["context"]
    return scoped, message


def _finding_metadata(finding: ReviewFinding) -> dict[str, JsonValue]:
    if finding.status == "rule_match_not_validated":
        return {
            "rule_id": finding.rule_id,
            "status": finding.status,
            "severity": "unknown",
        }
    location = finding.location
    place: dict[str, JsonValue] = {"kind": location.kind}
    if isinstance(location, FileLocation):
        place.update(path=location.path, start_line=location.start_line, end_line=location.end_line)
    elif isinstance(location, PackageLocation):
        place.update(name=location.name, version=location.version)
    metadata: dict[str, JsonValue] = {
        "rule_id": finding.rule_id,
        "severity": finding.severity,
        "location": place,
    }
    if finding.vulnerability is not None:
        metadata["vulnerability"] = {
            "ecosystem": finding.vulnerability.ecosystem,
            "namespace": finding.vulnerability.namespace,
            "fixed_versions": list(finding.vulnerability.fixed_versions),
        }
    return metadata


def _finding_context(finding: ReviewFinding) -> dict[str, JsonValue] | None:
    context = finding.context
    if context is None:
        return None
    if finding.status == "rule_match_not_validated":
        if context.origin == "rule_bundle" and context.description is not None:
            return {"origin": context.origin, "description": context.description}
        return None
    block: dict[str, JsonValue] = {"origin": context.origin}
    if context.title is not None:
        block["title"] = context.title
    if context.description is not None:
        block["description"] = context.description
    if context.remediation is not None:
        block["remediation"] = context.remediation
    return block


def _serialize_metadata(data: dict[str, JsonValue]) -> str:
    return json.dumps(data, ensure_ascii=True, separators=(",", ":"))


def metadata_message(data: dict[str, JsonValue]) -> str:
    message = _serialize_metadata(data)
    if len(message) > MAX_INPUT_BYTES:
        raise PermanentRoleError("review_role_input_too_large")
    return message


def validate_citations(refs: list[str], findings: dict[str, ScopedFinding]) -> None:
    if len(set(refs)) != len(refs) or any(ref not in findings for ref in refs):
        raise ModelRetry("invalid_local_refs")


def _retry_after(error: ModelHTTPError) -> timedelta | None:
    retry = error.retry_after
    if retry is not None and isfinite(retry) and retry >= 0:
        return timedelta(seconds=min(retry, 300))
    return None


async def _run_agent[Deps, Output](
    agent: Agent[Deps, Output],
    message: str,
    deps: Deps,
    limits: UsageLimits,
) -> AgentRunResult[Output]:
    try:
        return await agent.run(message, deps=deps, usage_limits=limits)
    except ReviewBudgetExhausted:
        raise
    except ModelHTTPError as exc:
        if exc.status_code == 429:
            failure = TransientRoleError(_retry_after(exc))
        elif 500 <= exc.status_code < 600:
            failure = TransientRoleError()
        else:
            failure = PermanentRoleError()
    except ModelConnectionError, httpx2.TransportError, TimeoutError:
        failure = TransientRoleError()
    except AgentRunError, UserError, ValidationError, ValueError:
        failure = PermanentRoleError()
    raise failure


async def run_role[Deps, Output](
    agent: Agent[Deps, Output],
    message: str,
    deps: Deps,
    settings: RoleModelSettings,
    role: Role,
    *,
    limits: UsageLimits,
    telemetry: ReviewTelemetry | None = None,
) -> tuple[Output, RoleProvenance]:
    observer = telemetry if telemetry is not None else NoOpReviewTelemetry()
    with observe(
        lambda: observer.role(
            role=role,
            provider=settings.provider,
            model_id=settings.model_id,
            prompt_version=settings.prompt_version,
        )
    ) as record:
        started = monotonic()
        outcome: ScopeOutcome = "failed"
        error_code: RoleErrorCode | None = "unexpected_error"
        result: AgentRunResult[Output] | None = None

        def observation() -> RoleObservation:
            usage = result.usage if result is not None else None
            return RoleObservation(
                duration_seconds=monotonic() - started,
                outcome=outcome,
                requests=usage.requests if usage is not None else None,
                tool_calls=usage.tool_calls if usage is not None else None,
                error_code=error_code,
            )

        try:
            result = await _run_agent(agent, message, deps, limits)
        except CancelledError:
            outcome, error_code = "cancelled", None
            raise
        except ReviewBudgetExhausted as exc:
            error_code = exc.code
            raise
        except TransientRoleError:
            error_code = "review_role_unavailable"
            raise
        except PermanentRoleError:
            error_code = "review_role_failed"
            raise
        else:
            outcome, error_code = "completed", None
        finally:
            record(observation)

    reported = result.response.model_name
    if reported is not None:
        try:
            reported = _REPORTED_MODEL.validate_python(reported, strict=True)
        except ValidationError:
            reported = None
    return result.output, RoleProvenance(
        role=role,
        provider=settings.provider,
        prompt_version=settings.prompt_version,
        requested_model_id=settings.model_id,
        reported_model_id=reported,
    )
