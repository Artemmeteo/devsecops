import asyncio
from datetime import timedelta
from unittest.mock import AsyncMock, call
from uuid import uuid4

import pytest

from agenticsec.application.ports.project_review import (
    ReviewJobMessage,
    ReviewJobPublisher,
    ReviewOutboxClaim,
    ReviewOutboxStore,
    ReviewStoreError,
)
from agenticsec.services.project_review_sender import ReviewOutboxSender, ReviewSendResult
from tests.project_review_telemetry import RecordingTelemetry


@pytest.fixture
def claim():
    return ReviewOutboxClaim(
        message=ReviewJobMessage(schema_version=1, review_id=uuid4(), dispatch_generation=1),
        lease_token=uuid4(),
        publish_count=3,
        publish_window=timedelta(seconds=20),
    )


@pytest.fixture
def store(claim):
    store = AsyncMock(spec=ReviewOutboxStore)
    store.claim_next.return_value = claim
    store.settle.return_value = "retry_scheduled"
    return store


@pytest.fixture
def publisher():
    return AsyncMock(spec=ReviewJobPublisher)


@pytest.mark.parametrize(
    "outcome,count,delay,settlement",
    [
        ("confirmed", 1, 0, "confirmed"),
        ("rejected", 3, 3, "retry_scheduled"),
        ("rejected", 1000, 8, "retry_scheduled"),
        ("unroutable", 3, 8, "retry_scheduled"),
        ("unknown", 3, 1, "retry_scheduled"),
    ],
)
async def test_publish_after_claim_and_settle_each_outcome(
    store, publisher, claim, outcome, count, delay, settlement
):
    telemetry = RecordingTelemetry()
    claim = claim.model_copy(update={"publish_count": count, "outbox_wait_ms": 123})
    store.claim_next.return_value = claim
    store.settle.return_value = settlement

    async def publish(message):
        assert telemetry.active.get() == ("dispatch",)
        store.claim_next.assert_awaited_once()
        store.settle.assert_not_called()
        return outcome

    publisher.publish.side_effect = publish
    sender = ReviewOutboxSender(
        store, publisher, max_retry_interval=timedelta(seconds=8), telemetry=telemetry
    )
    assert await sender.send_once() == ReviewSendResult(outcome=outcome, settlement=settlement)
    [(name, fields, span)] = telemetry.observations
    assert name == "dispatch"
    assert fields == dict(
        review_id=claim.message.review_id, dispatch_generation=1, outbox_wait_ms=123
    )
    assert (span.publish_outcome, span.settlement, span.status) == (
        outcome,
        settlement,
        "completed",
    )
    assert 0 <= span.confirm_wait_ms <= span.duration_ms
    publisher.publish.assert_awaited_once_with(claim.message)
    store.settle.assert_awaited_once_with(claim, outcome, timedelta(seconds=delay))


@pytest.mark.parametrize("window,confirm", [(20, 0.01), (0.05, 20)])
async def test_publish_wait_is_bounded_by_confirm_timeout_and_publish_window(
    store, publisher, claim, window, confirm
):
    claim = claim.model_copy(update={"publish_window": timedelta(seconds=window)})
    store.claim_next.return_value = claim

    async def stall(message):
        await asyncio.Event().wait()

    publisher.publish.side_effect = stall
    sender = ReviewOutboxSender(store, publisher, confirm_timeout=timedelta(seconds=confirm))
    async with asyncio.timeout(1):
        assert (await sender.send_once()).outcome == "unknown"
    publisher.publish.assert_awaited_once_with(claim.message)
    store.settle.assert_awaited_once_with(claim, "unknown", timedelta(seconds=1))


async def test_expired_claim_is_settled_without_publishing(store, publisher, claim):
    claim = claim.model_copy(update={"publish_window": timedelta(0)})
    store.claim_next.return_value = claim
    store.settle.return_value = "failed"
    sender = ReviewOutboxSender(store, publisher)
    assert await sender.send_once() == ReviewSendResult(outcome="expired", settlement="failed")
    publisher.publish.assert_not_called()
    store.settle.assert_awaited_once_with(claim, "expired", timedelta(0))


async def test_lost_connection_keeps_message_identity_for_retry(store, publisher, claim):
    retry = claim.model_copy(update={"lease_token": uuid4(), "publish_count": 4})
    store.claim_next.side_effect = [claim, retry]
    store.settle.side_effect = ["retry_scheduled", "confirmed"]
    publisher.publish.side_effect = [ConnectionResetError(), "confirmed"]
    sender = ReviewOutboxSender(store, publisher)
    assert (await sender.send_once()).outcome == "unknown"
    assert (await sender.send_once()).outcome == "confirmed"
    assert publisher.publish.await_args_list == [call(claim.message)] * 2


async def test_run_recovers_from_settlement_and_claim_errors(store, publisher, claim, caplog):
    retry = claim.model_copy(update={"lease_token": uuid4(), "publish_count": 4})
    store.claim_next.side_effect = [claim, ReviewStoreError("synthetic_claim"), None, retry]
    publisher.publish.return_value = "confirmed"
    sender = ReviewOutboxSender(store, publisher, idle_interval=timedelta(milliseconds=1))

    async def settle(current, outcome, delay):
        if current == claim:
            raise ReviewStoreError("synthetic_settlement")
        sender.stop()
        return "confirmed"

    store.settle.side_effect = settle
    async with asyncio.timeout(1):
        await sender.run()
    assert store.claim_next.await_count == 4
    assert publisher.publish.await_args_list == [call(claim.message)] * 2
    assert store.settle.await_args_list == [
        call(claim, "confirmed", timedelta(0)),
        call(retry, "confirmed", timedelta(0)),
    ]
    assert [record.message for record in caplog.records] == [
        "project_review_outbox_storage_error"
    ] * 2


async def test_stop_during_publish_settles_claim_and_stops_intake(store, publisher, claim):
    stop = asyncio.Event()
    sender = ReviewOutboxSender(store, publisher, stop=stop)

    async def publish(message):
        stop.set()
        return "confirmed"

    publisher.publish.side_effect = publish
    async with asyncio.timeout(1):
        await sender.run()
    assert await sender.send_once() is None
    store.claim_next.assert_awaited_once()
    store.settle.assert_awaited_once_with(claim, "confirmed", timedelta(0))


async def test_stop_wakes_idle_sender(store, publisher):
    empty = asyncio.Event()
    sender = ReviewOutboxSender(store, publisher, idle_interval=timedelta(minutes=1))

    async def claim_next():
        empty.set()
        return None

    store.claim_next.side_effect = claim_next
    async with asyncio.timeout(1), asyncio.TaskGroup() as group:
        group.create_task(sender.run())
        await empty.wait()
        sender.stop()
    store.claim_next.assert_awaited_once()
    publisher.publish.assert_not_called()


def test_sender_rejects_inverted_retry_bounds(store, publisher):
    with pytest.raises(ValueError, match="invalid_review_sender_interval"):
        ReviewOutboxSender(store, publisher, max_retry_interval=timedelta(milliseconds=10))


async def test_settlement_error_preserves_confirmed_publish_observation(store, publisher):
    telemetry = RecordingTelemetry()
    store.settle.side_effect = ReviewStoreError("private storage detail")
    publisher.publish.return_value = "confirmed"
    with pytest.raises(ReviewStoreError):
        await ReviewOutboxSender(store, publisher, telemetry=telemetry).send_once()
    [(_, _, span)] = telemetry.observations
    assert (span.status, span.publish_outcome, span.settlement) == ("error", "confirmed", None)
    assert "private storage detail" not in span.model_dump_json()
