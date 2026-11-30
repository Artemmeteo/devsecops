import asyncio
from datetime import timedelta
from unittest.mock import AsyncMock, call
from uuid import uuid4

import pytest
from pydantic import ValidationError

from agenticsec.project_runs.jobs import WorkerPool
from agenticsec.project_runs.outbox import OutboxClaim, ProjectJobMessage
from agenticsec.services.project_outbox_sender import ProjectOutboxSender, SendResult


@pytest.fixture
def claim():
    return OutboxClaim(
        message=ProjectJobMessage(execution_id=uuid4(), dispatch_generation=1),
        worker_pool=WorkerPool.code,
        lease_token=uuid4(),
        publish_count=4,
        publish_window=timedelta(seconds=20),
    )


def test_v1_body_contains_only_the_delivery_identity(claim):
    message = claim.message
    assert message.model_dump(mode="json") == {
        "execution_id": str(message.execution_id),
        "dispatch_generation": 1,
    }
    assert ProjectJobMessage.model_validate_json(message.model_dump_json()) == message
    with pytest.raises(ValidationError):
        ProjectJobMessage.model_validate(message.model_dump() | {"worker_pool": "secret"})
    for generation in (True, 0, "1"):
        with pytest.raises(ValidationError):
            ProjectJobMessage(execution_id=message.execution_id, dispatch_generation=generation)


@pytest.mark.parametrize(
    "outcome,delay,settled",
    [
        ("confirmed", 0, "confirmed"),
        ("unknown", 1, "retry_scheduled"),
        ("rejected", 4, "retry_scheduled"),
        ("unroutable", 8, "retry_scheduled"),
    ],
)
async def test_send_once_routes_the_claim_and_settles_each_broker_outcome(
    claim, outcome, delay, settled
):
    store, publisher = AsyncMock(), AsyncMock()
    store.claim_next.return_value = claim
    store.settle.return_value = settled
    publisher.publish.return_value = outcome
    sender = ProjectOutboxSender(
        store, publisher, [WorkerPool.code], max_retry_interval=timedelta(seconds=8)
    )
    assert await sender.send_once() == SendResult(outcome=outcome, settlement=settled)
    publisher.publish.assert_awaited_once_with(claim.message, worker_pool=WorkerPool.code)
    store.settle.assert_awaited_once_with(claim, outcome, timedelta(seconds=delay))


async def test_full_pool_cannot_starve_healthy_pool_and_backoff_is_capped(claim):
    store, publisher = AsyncMock(), AsyncMock()
    full = claim.model_copy(update={"publish_count": 999})
    healthy = claim.model_copy(
        update={
            "worker_pool": WorkerPool.secret,
            "message": ProjectJobMessage(execution_id=uuid4(), dispatch_generation=1),
        }
    )
    store.claim_next.side_effect = [full, healthy, full]
    store.settle.side_effect = ["retry_scheduled", "confirmed", "retry_scheduled"]
    publisher.publish.side_effect = ["rejected", "confirmed", "rejected"]
    sender = ProjectOutboxSender(store, publisher, [WorkerPool.code, WorkerPool.secret])
    assert [(await sender.send_once()).outcome for _ in range(3)] == [
        "rejected",
        "confirmed",
        "rejected",
    ]
    assert store.claim_next.await_args_list == [
        call(WorkerPool.code),
        call(WorkerPool.secret),
        call(WorkerPool.code),
    ]
    assert publisher.publish.await_args_list[1] == call(
        healthy.message, worker_pool=WorkerPool.secret
    )
    assert store.settle.await_args.args[-1] == timedelta(seconds=30)


async def test_lost_confirmation_republishes_identical_body(claim):
    store, publisher = AsyncMock(), AsyncMock()
    store.claim_next.side_effect = [
        claim,
        claim.model_copy(update={"lease_token": uuid4(), "publish_count": 5}),
    ]
    store.settle.side_effect = ["retry_scheduled", "confirmed"]
    publisher.publish.side_effect = [ConnectionResetError(), "confirmed"]
    sender = ProjectOutboxSender(store, publisher, [WorkerPool.code])
    assert (await sender.send_once()).outcome == "unknown"
    assert (await sender.send_once()).outcome == "confirmed"
    assert (
        publisher.publish.await_args_list == [call(claim.message, worker_pool=WorkerPool.code)] * 2
    )


async def test_expired_claim_skips_publication(claim):
    store, publisher = AsyncMock(), AsyncMock()
    store.claim_next.return_value = claim.model_copy(update={"publish_window": timedelta(0)})
    store.settle.return_value = "failed"
    sender = ProjectOutboxSender(store, publisher, [WorkerPool.code])
    assert await sender.send_once() == SendResult(outcome="expired", settlement="failed")
    publisher.publish.assert_not_called()


async def test_stop_during_publish_finishes_settle_and_stops_new_claims(claim):
    stop = asyncio.Event()
    store, publisher = AsyncMock(), AsyncMock()
    store.claim_next.return_value = claim
    store.settle.return_value = "confirmed"

    async def publish(message, *, worker_pool):
        stop.set()
        return "confirmed"

    publisher.publish.side_effect = publish
    sender = ProjectOutboxSender(store, publisher, [WorkerPool.code, WorkerPool.secret], stop=stop)
    async with asyncio.timeout(1):
        await sender.run()
    store.claim_next.assert_awaited_once()
    store.settle.assert_awaited_once()


async def test_unresponsive_broker_returns_unknown_at_confirm_timeout(claim):
    store, publisher = AsyncMock(), AsyncMock()
    store.claim_next.return_value = claim
    store.settle.return_value = "retry_scheduled"

    async def stalled(message, *, worker_pool):
        await asyncio.Event().wait()

    publisher.publish.side_effect = stalled
    sender = ProjectOutboxSender(
        store, publisher, [WorkerPool.code], confirm_timeout=timedelta(milliseconds=5)
    )
    async with asyncio.timeout(1):
        assert (await sender.send_once()).outcome == "unknown"
