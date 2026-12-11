"""Shared metadata projection and SDK boundary for review roles."""

import json
from asyncio import CancelledError
from dataclasses import dataclass
from datetime import timedelta
from math import isfinite
from time import monotonic
from typing import Annotated

import httpx2
from pydantic import Field, JsonValue, StringConstraints, TypeAdapter, ValidationError
from pydantic_ai import Agent, AgentRunResult, ModelRetry
from pydantic_ai.exceptions import AgentRunError, ModelConnectionError, ModelHTTPError, UserError
from pydantic_ai.usage import UsageLimits

from project_review.application.errors import PermanentRoleError, TransientRoleError
from project_review.application.ports.telemetry import (
    NoOpReviewTelemetry,
    ReviewTelemetry,
    RoleErrorCode,
    RoleObservation,
    ScopeOutcome,
    observe,
)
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

MAX_INPUT_BYTES = 16 * 1024
MAX_FINDINGS = 32
LocalRef = Annotated[str, Field(pattern=r"^f[1-9][0-9]?$")]
LocalRefs = Annotated[list[LocalRef], Field(min_length=1, max_length=MAX_FINDINGS)]
Rationale = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1500)]
_REPORTED_MODEL = TypeAdapter(Annotated[ModelId, Field(max_length=200)])


@dataclass(frozen=True)
class ScopedFinding:
    ref: FindingRef
    metadata: dict[str, JsonValue]


def scoped_findings(findings: tuple[ReviewFinding, ...]) -> dict[str, ScopedFinding]:
    if len(findings) > MAX_FINDINGS:
        raise PermanentRoleError("review_role_input_too_large")
    if len({finding.ref for finding in findings}) != len(findings):
        raise PermanentRoleError()
    return {
        f"f{index}": ScopedFinding(finding.ref, _finding_metadata(finding))
        for index, finding in enumerate(findings, start=1)
    }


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


def metadata_message(data: dict[str, JsonValue]) -> str:
    message = json.dumps(data, ensure_ascii=True, separators=(",", ":"))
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
