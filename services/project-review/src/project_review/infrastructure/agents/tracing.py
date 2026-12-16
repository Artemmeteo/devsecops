from asyncio import CancelledError
from collections.abc import Awaitable, Callable, Sequence
from contextlib import suppress
from time import monotonic
from typing import override

import httpx2
from pydantic import ValidationError
from pydantic_ai import ModelRetry, RunContext, Tool, ToolDefinition
from pydantic_ai.capabilities import (
    AbstractCapability,
    OutputContext,
    RawOutput,
    RawToolArgs,
    ValidatedToolArgs,
    WrapModelRequestHandler,
    WrapOutputProcessHandler,
    WrapOutputValidateHandler,
    WrapToolExecuteHandler,
)
from pydantic_ai.exceptions import (
    ModelConnectionError,
    ModelHTTPError,
    ToolRetryError,
    UnexpectedModelBehavior,
)
from pydantic_ai.messages import ModelResponse, ToolCallPart
from pydantic_ai.models import ModelRequestContext

from project_review.application.budget import ReviewBudgetExhausted
from project_review.application.ports.telemetry import (
    ModelRequestErrorCode,
    ModelRequestObservation,
    OutputObservation,
    OutputStage,
    RetryableScopeOutcome,
    ReviewTelemetry,
    ToolExecutionObservation,
    ToolExecutionOutcome,
    ToolName,
    observe,
)
from project_review.models import Role

from .role_support import ContextRoleDeps
from .settings import RoleModelSettings


class ReviewTracingCapability[DepsT](AbstractCapability[DepsT]):
    def __init__(
        self,
        role: Role,
        settings: RoleModelSettings,
        telemetry: ReviewTelemetry,
        *,
        tools: Sequence[Tool[DepsT]],
    ) -> None:
        self._role = role
        self._provider = settings.provider
        self._model_id = settings.model_id
        self._telemetry = telemetry
        self._tool_names = {tool.name: ToolName(tool.name) for tool in tools}

    def _tool_name(self, tool_def: ToolDefinition) -> ToolName | None:
        if tool_def.kind == "output":
            return None
        return self._tool_names.get(tool_def.name)

    def _charged_tokens(self, ctx: RunContext[DepsT]) -> int | None:
        return None

    @override
    async def wrap_model_request(
        self,
        ctx: RunContext[DepsT],
        *,
        request_context: ModelRequestContext,
        handler: WrapModelRequestHandler,
    ) -> ModelResponse:
        with observe(
            lambda: self._telemetry.model_request(
                role=self._role, provider=self._provider, model_id=self._model_id
            )
        ) as record:
            started = monotonic()
            outcome: RetryableScopeOutcome = "failed"
            error_code: ModelRequestErrorCode | None = "model_request_failed"
            response: ModelResponse | None = None

            def observation() -> ModelRequestObservation:
                usage = response.usage if response is not None else None
                if usage is not None and usage.unmeasured_requests:
                    usage = None
                return ModelRequestObservation(
                    duration_seconds=monotonic() - started,
                    outcome=outcome,
                    error_code=error_code,
                    input_tokens=usage.input_tokens if usage is not None else None,
                    output_tokens=usage.output_tokens if usage is not None else None,
                    charged_tokens=self._charged_tokens(ctx),
                )

            try:
                response = await handler(request_context)
            except CancelledError:
                outcome, error_code = "cancelled", None
                raise
            except ReviewBudgetExhausted as exc:
                error_code = exc.code
                raise
            except ModelRetry:
                outcome, error_code = "retry_requested", None
                raise
            except ModelHTTPError as exc:
                if exc.status_code == 429 or 500 <= exc.status_code < 600:
                    error_code = "model_unavailable"
                raise
            except ModelConnectionError, httpx2.TransportError, TimeoutError:
                error_code = "model_unavailable"
                raise
            else:
                outcome, error_code = "completed", None
                return response
            finally:
                record(observation)

    @override
    async def wrap_tool_execute(
        self,
        ctx: RunContext[DepsT],
        *,
        call: ToolCallPart,
        tool_def: ToolDefinition,
        args: ValidatedToolArgs,
        handler: WrapToolExecuteHandler,
    ) -> object:
        tool = self._tool_name(tool_def)
        if tool is None:
            return await handler(args)

        with observe(lambda: self._telemetry.tool_execution(role=self._role, tool=tool)) as record:
            started = monotonic()
            outcome: ToolExecutionOutcome = "error"
            result: object = None

            def observation() -> ToolExecutionObservation:
                result_outcome = outcome
                if (
                    tool == "read_excerpt"
                    and isinstance(result, dict)
                    and result.get("status") == "excerpt_unavailable"
                ):
                    result_outcome = "unavailable"
                return ToolExecutionObservation(
                    duration_seconds=monotonic() - started, outcome=result_outcome
                )

            try:
                result = await handler(args)
            except CancelledError:
                outcome = "cancelled"
                raise
            except ModelRetry, ToolRetryError, ValidationError:
                outcome = "retry_requested"
                raise
            except UnexpectedModelBehavior as exc:
                if isinstance(exc.__cause__, ModelRetry):
                    outcome = "retry_requested"
                raise
            else:
                outcome = "ok"
                return result
            finally:
                record(observation)

    @override
    async def on_tool_validate_error(
        self,
        ctx: RunContext[DepsT],
        *,
        call: ToolCallPart,
        tool_def: ToolDefinition,
        args: RawToolArgs,
        error: ValidationError | ModelRetry,
    ) -> ValidatedToolArgs:
        if (tool := self._tool_name(tool_def)) is not None:
            with suppress(Exception):
                self._telemetry.tool_validation_error(
                    role=self._role, tool=tool, outcome="invalid_arguments"
                )
        return await super().on_tool_validate_error(
            ctx, call=call, tool_def=tool_def, args=args, error=error
        )

    @override
    async def wrap_output_validate(
        self,
        ctx: RunContext[DepsT],
        *,
        output_context: OutputContext,
        output: RawOutput,
        handler: WrapOutputValidateHandler,
    ) -> object:
        return await self._wrap_output("validation", lambda: handler(output))

    @override
    async def wrap_output_process(
        self,
        ctx: RunContext[DepsT],
        *,
        output_context: OutputContext,
        output: object,
        handler: WrapOutputProcessHandler,
    ) -> object:
        return await self._wrap_output("processing", lambda: handler(output))

    async def _wrap_output(
        self, stage: OutputStage, run: Callable[[], Awaitable[object]]
    ) -> object:
        with observe(lambda: self._telemetry.output(stage=stage)) as record:
            started = monotonic()
            outcome: RetryableScopeOutcome = "failed"
            try:
                result = await run()
            except CancelledError:
                outcome = "cancelled"
                raise
            except ValidationError, ModelRetry, ToolRetryError:
                outcome = "retry_requested"
                raise
            else:
                outcome = "completed"
                return result
            finally:
                record(
                    lambda: OutputObservation(
                        duration_seconds=monotonic() - started, outcome=outcome
                    )
                )


class ContextRoleTracingCapability(ReviewTracingCapability[ContextRoleDeps]):
    @override
    def _charged_tokens(self, ctx: RunContext[ContextRoleDeps]) -> int | None:
        return ctx.deps.charged_tokens

    @override
    async def on_output_validate_error(
        self,
        ctx: RunContext[ContextRoleDeps],
        *,
        output_context: OutputContext,
        output: RawOutput,
        error: ValidationError | ModelRetry,
    ) -> object:
        # Default schema retry feedback may include the invalid output.
        code = {
            "evidence_verifier": "invalid_evidence_output",
            "recommendation_writer": "invalid_recommendation_output",
        }[self._role]
        raise ModelRetry(code) from None
