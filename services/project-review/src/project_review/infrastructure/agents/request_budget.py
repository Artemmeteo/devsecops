from typing import override

from pydantic import TypeAdapter
from pydantic_ai import RunContext, ToolDefinition
from pydantic_ai.capabilities import AbstractCapability, WrapModelRequestHandler
from pydantic_ai.messages import (
    InstructionPart,
    ModelMessagesTypeAdapter,
    ModelRequest,
    ModelResponse,
)
from pydantic_ai.models import ModelRequestContext
from pydantic_ai.usage import UsageLimits

from project_review.application.errors import PermanentRoleError

from .exchange_timeout import review_exchange_timeout
from .role_support import ContextRoleDeps

_OUTPUT_TOOLS = TypeAdapter(list[ToolDefinition])
CONTEXT_ROLE_LIMITS = UsageLimits(request_limit=2, tool_calls_limit=0)


def estimate_input_tokens(context: ModelRequestContext) -> int:
    params = context.model_request_parameters
    instructions = InstructionPart.join(params.instruction_parts or [])
    instruction_bytes = 0
    if instructions and not any(
        isinstance(message, ModelRequest) and instructions in (message.instructions or "")
        for message in context.messages
    ):
        instruction_bytes = len(instructions.encode("utf-8"))
    return (
        len(ModelMessagesTypeAdapter.dump_json(context.messages))
        + instruction_bytes
        + len(_OUTPUT_TOOLS.dump_json(params.output_tools))
        + 256
    )


class ReviewRequestBudgetCapability(AbstractCapability[ContextRoleDeps]):
    @override
    async def wrap_model_request(
        self,
        ctx: RunContext[ContextRoleDeps],
        *,
        request_context: ModelRequestContext,
        handler: WrapModelRequestHandler,
    ) -> ModelResponse:
        deps = ctx.deps
        budget = deps.budget
        deps.charged_tokens = None
        async with budget.within_deadline():
            max_tokens = (request_context.model_settings or {}).get("max_tokens")
            if max_tokens is None:
                raise PermanentRoleError()
            estimate = estimate_input_tokens(request_context) + max_tokens
            reservation = await budget.reserve(estimate)
            deps.charged_tokens = reservation.estimated_tokens
            with review_exchange_timeout(budget.limits.network_timeout_seconds):
                response = await handler(request_context)
            usage = response.usage
            if (
                usage is not None
                and not usage.unmeasured_requests
                and usage.input_tokens >= 0
                and usage.output_tokens >= 0
            ):
                actual = usage.input_tokens + usage.output_tokens
                await budget.reconcile(reservation, actual)
                deps.charged_tokens = actual
        return response
