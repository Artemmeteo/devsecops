import asyncio
import json
import re
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, call
from uuid import uuid4

import aio_pika
import pytest
from aio_pika.exceptions import DeliveryError, PublishError
from pamqp.commands import Basic

from agenticsec.application.ports.project_review import ReviewJobMessage
from agenticsec.config import RabbitSettings
from agenticsec.infrastructure.rabbitmq import project_review as amqp
from agenticsec.infrastructure.rabbitmq import project_scan
from tests.project_review_telemetry import RecordingTelemetry


@pytest.fixture
def settings():
    return RabbitSettings(
        url="amqp://localhost/project%2Fshared",
        management_url="http://localhost:15672",
        queue_max_length=8,
        queue_ttl_ms=1000,
        delivery_limit=2,
        max_message_bytes=128,
        _env_file=None,
    )


@pytest.fixture
def message():
    return ReviewJobMessage(schema_version=1, review_id=uuid4(), dispatch_generation=2)


async def test_review_topology_declares_only_its_durable_quorum_pair(settings):
    channel = AsyncMock()
    jobs, dlx, queue, dead = (AsyncMock() for _ in range(4))
    channel.declare_exchange.side_effect = [jobs, dlx]
    channel.declare_queue.side_effect = [dead, queue]
    assert await amqp.declare_topology(channel, settings) is jobs
    assert channel.declare_exchange.await_args_list == [
        call("project.review.jobs.v1", aio_pika.ExchangeType.DIRECT, durable=True),
        call("project.review.dlx.v1", aio_pika.ExchangeType.DIRECT, durable=True),
    ]
    common = {"x-queue-type": "quorum", "x-max-length": 8, "x-overflow": "reject-publish"}
    assert channel.declare_queue.await_args_list == [
        call("project.review.dlq", durable=True, arguments=common),
        call(
            "project.review",
            durable=True,
            arguments={
                **common,
                "x-message-ttl": 1000,
                "x-delivery-limit": 2,
                "x-dead-letter-exchange": "project.review.dlx.v1",
                "x-dead-letter-routing-key": "review",
                "x-dead-letter-strategy": "at-least-once",
            },
        ),
    ]
    dead.bind.assert_awaited_once_with(dlx, routing_key="review")
    queue.bind.assert_awaited_once_with(jobs, routing_key="review")


@pytest.mark.parametrize("reply", [201, 204, 400])
async def test_review_policy_uses_shared_vhost_and_matches_only_review_queue(
    settings, monkeypatch, reply
):
    client, connection = MagicMock(), MagicMock()
    monkeypatch.setattr(amqp, "HTTPConnection", client)
    http = client.return_value
    http.getresponse.return_value.__enter__.return_value.status = reply
    channel = connection.channel.return_value.__aenter__.return_value

    async def declare(name, *args, **kwargs):
        http.close.assert_called_once()

    channel.declare_exchange = AsyncMock(side_effect=declare)
    if reply == 400:
        with pytest.raises(OSError, match="rabbitmq_review_policy_failed"):
            await amqp.prepare_topology(connection, settings, 1)
        connection.channel.assert_not_called()
    else:
        await amqp.prepare_topology(connection, settings, 1)
        connection.channel.assert_called_once_with(publisher_confirms=False)
        assert channel.declare_exchange.await_count == 2

    assert http.request.call_args.args == ("PUT", "/api/policies/project%2Fshared/project-review")
    policy = json.loads(http.request.call_args.kwargs["body"])
    pattern = re.compile(policy.pop("pattern"))
    assert pattern.search("project.review")
    assert all(
        not pattern.search(name)
        for name in (
            "projectXreview",
            "other.project.review",
            "project.review.dlq",
            *(route.queue for route in project_scan.ROUTES.values()),
            *(route.dlq for route in project_scan.ROUTES.values()),
        )
    )
    assert policy == {
        "apply-to": "quorum_queues",
        "priority": 10,
        "definition": {
            "dead-letter-strategy": "at-least-once",
            "dead-letter-exchange": "project.review.dlx.v1",
            "overflow": "reject-publish",
        },
    }


async def test_prepare_requires_management_endpoint(settings):
    connection = MagicMock()
    with pytest.raises(ValueError, match="rabbitmq_management_url_required"):
        await amqp.prepare_topology(
            connection, settings.model_copy(update={"management_url": None}), 1
        )
    connection.channel.assert_not_called()


@pytest.mark.parametrize(
    "reply,outcome",
    [
        (Basic.Ack(), "confirmed"),
        (Basic.Nack(), "rejected"),
        (DeliveryError(None, Basic.Reject()), "rejected"),
        (Basic.Return(), "unroutable"),
        (DeliveryError(None, Basic.Return()), "unroutable"),
        (PublishError(SimpleNamespace(delivery=Basic.Return()), Basic.Return()), "unroutable"),
        (ConnectionResetError(), "unknown"),
        (TimeoutError(), "unknown"),
        (None, "unknown"),
    ],
)
async def test_open_publisher_classifies_confirm_and_builds_envelope(
    settings, message, reply, outcome
):
    connection, exchange = MagicMock(), AsyncMock()
    channel = connection.channel.return_value.__aenter__.return_value
    channel.declare_exchange = AsyncMock(side_effect=[exchange, AsyncMock()])
    exchange.publish.side_effect = [reply]
    async with amqp.open_review_publisher(connection, settings) as publisher:
        assert await publisher.publish(message) == outcome
    connection.channel.assert_called_once_with(publisher_confirms=True, on_return_raises=True)
    connection.channel.return_value.__aexit__.assert_awaited_once()
    (outgoing,) = exchange.publish.await_args.args
    assert type(outgoing.headers[amqp.PUBLISHED_AT_HEADER]) is int
    assert outgoing.content_type == "application/json"
    assert outgoing.delivery_mode == aio_pika.DeliveryMode.PERSISTENT
    assert outgoing.message_id == f"{message.review_id}:2"
    assert json.loads(outgoing.body) == {
        "schema_version": 1,
        "review_id": str(message.review_id),
        "dispatch_generation": 2,
    }
    assert exchange.publish.await_args.kwargs == {
        "routing_key": "review",
        "mandatory": True,
        "timeout": settings.confirm_timeout,
    }
    assert amqp.decode_review_delivery(outgoing, settings) == message


async def test_timed_out_confirmation_is_unknown(settings, message):
    exchange = AsyncMock()

    async def stall(*args, **kwargs):
        await asyncio.Event().wait()

    exchange.publish.side_effect = stall
    settings = settings.model_copy(update={"confirm_timeout": 0.01})
    async with asyncio.timeout(1):
        assert await amqp.RabbitReviewPublisher(exchange, settings).publish(message) == "unknown"


async def test_size_limit_applies_before_publish_and_decode(settings, message):
    exchange = AsyncMock()
    exchange.publish.return_value = Basic.Ack()
    publisher = amqp.RabbitReviewPublisher(exchange, settings)
    base_length = len(message.model_dump_json().encode())
    generation = 10 ** (settings.max_message_bytes - base_length)
    fits = message.model_copy(update={"dispatch_generation": generation})
    oversized = message.model_copy(update={"dispatch_generation": generation * 10})
    assert await publisher.publish(fits) == "confirmed"
    packet = exchange.publish.await_args.args[0]
    assert len(packet.body) == settings.max_message_bytes
    assert amqp.decode_review_delivery(packet, settings) == fits
    assert await publisher.publish(oversized) == "rejected"
    exchange.publish.assert_awaited_once()
    packet = SimpleNamespace(
        body=oversized.model_dump_json().encode(),
        content_type=packet.content_type,
        message_id=f"{message.review_id}:{oversized.dispatch_generation}",
    )
    with pytest.raises(ValueError, match="invalid_review_envelope"):
        amqp.decode_review_delivery(packet, settings)


@pytest.mark.parametrize(
    "change,error",
    [
        ({"content_type": "text/plain"}, "invalid_review_envelope"),
        ({"message_id": "wrong"}, "invalid_review_message_id"),
        ({"message_id": None}, "invalid_review_message_id"),
        ({"body": b"{broken"}, "invalid_review_envelope"),
        ({"body": b"\xff"}, "invalid_review_envelope"),
        ({"suffix": b',"schema_version":1}'}, "invalid_review_envelope"),
        ({"suffix": b',"extra":"synthetic"}'}, "invalid_review_envelope"),
        ({"fields": {"dispatch_generation": "2"}}, "invalid_review_envelope"),
        ({"fields": {"schema_version": True}}, "invalid_review_envelope"),
    ],
)
def test_decode_rejects_bad_envelope(settings, message, change, error):
    body = message.model_dump_json().encode()
    if "suffix" in change:
        body = body[:-1] + change["suffix"]
    if "fields" in change:
        body = json.dumps(message.model_dump(mode="json") | change["fields"]).encode()
    packet = SimpleNamespace(
        **(
            {
                "body": body,
                "content_type": "application/json",
                "message_id": f"{message.review_id}:2",
            }
            | {k: v for k, v in change.items() if k in {"body", "content_type", "message_id"}}
        )
    )
    with pytest.raises(ValueError, match=error):
        amqp.decode_review_delivery(packet, settings)


@pytest.mark.parametrize(
    "redelivered,header,delay",
    [
        (False, 900, 100),
        (False, None, None),
        (True, 900, None),
        (False, True, None),
        (False, "900", None),
        (False, -1, None),
        (False, 1001, None),
    ],
)
async def test_delivery_latency_and_broker_settlement(
    settings, message, monkeypatch, redelivered, header, delay
):
    telemetry = RecordingTelemetry()
    monkeypatch.setattr(amqp, "time_ns", lambda: 1_000_000_000)
    packet = AsyncMock()
    packet.body = message.model_dump_json().encode()
    packet.content_type = "application/json"
    packet.message_id = amqp.message_id(message)
    packet.redelivered = redelivered
    packet.headers = {} if header is None else {amqp.PUBLISHED_AT_HEADER: header}

    async def ack():
        assert telemetry.active.get() == ("delivery",)
        assert not telemetry.observations

    packet.ack.side_effect = ack
    await amqp.consume_delivery(
        packet, AsyncMock(return_value="ack"), settings, telemetry=telemetry
    )
    [(name, fields, result)] = telemetry.observations
    assert name == "delivery"
    assert fields == dict(
        review_id=message.review_id, dispatch_generation=2, publish_to_receive_ms=delay
    )
    assert (result.disposition, result.status) == ("ack", "completed")
    packet.ack.assert_awaited_once()


@pytest.mark.parametrize("disposition", ["ack", "reject", "requeue"])
async def test_broker_failure_leaves_delivery_observation_unsuccessful(
    settings, message, disposition
):
    telemetry = RecordingTelemetry()
    packet = AsyncMock()
    packet.body = message.model_dump_json().encode()
    packet.content_type = "application/json"
    packet.message_id = amqp.message_id(message)
    packet.redelivered = True
    failure = OSError("private broker detail")

    async def fail(**kwargs):
        assert telemetry.active.get() == ("delivery",)
        raise failure

    packet.ack.side_effect = packet.reject.side_effect = fail
    with pytest.raises(OSError) as caught:
        await amqp.consume_delivery(
            packet,
            AsyncMock(return_value=disposition),
            settings.model_copy(update={"requeue_delay": 0.001}),
            telemetry=telemetry,
        )
    assert caught.value is failure
    if disposition == "ack":
        packet.ack.assert_awaited_once_with()
    else:
        packet.reject.assert_awaited_once_with(requeue=disposition == "requeue")
    [(_, _, span)] = telemetry.observations
    assert (span.status, span.disposition) == ("error", disposition)
    assert "private broker detail" not in span.model_dump_json()
