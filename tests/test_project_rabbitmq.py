import asyncio
import json
import re
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, call
from uuid import uuid4

import aio_pika
import pytest
from aio_pika.abc import AbstractIncomingMessage
from aio_pika.exceptions import DeliveryError, PublishError
from pamqp.commands import Basic

from agenticsec.application.ports.project_execution import ExecutionStore
from agenticsec.infrastructure.rabbitmq import project_scan as amqp
from agenticsec.project_runs.jobs import WorkerPool
from agenticsec.project_runs.outbox import ProjectJobMessage
from agenticsec.project_runs.port import RunStoreError

POOLS = ("code", "config", "secret", "dependencies", "image")


@pytest.fixture
def settings():
    return amqp.RabbitSettings(
        url="amqp://localhost/",
        queue_ttl_ms=1200,
        delivery_limit=2,
        queue_max_length=10,
        prefetch=3,
        requeue_delay=0.001,
        _env_file=None,
    )


@pytest.fixture
def envelope():
    return ProjectJobMessage(execution_id=uuid4(), dispatch_generation=2)


@pytest.fixture
def delivery(envelope):
    result = AsyncMock(spec=AbstractIncomingMessage)
    result.body = envelope.model_dump_json().encode()
    result.content_type = "application/json"
    result.message_id = f"{envelope.execution_id}:2"
    return result


async def test_topology_declares_and_binds_durable_quorum_pairs(settings):
    channel = AsyncMock()
    queues = [AsyncMock() for _ in range(2 * len(POOLS))]
    jobs, dlx = AsyncMock(), AsyncMock()
    channel.declare_exchange.side_effect = [jobs, dlx]
    channel.declare_queue.side_effect = queues
    assert await amqp.declare_topology(channel, settings) is jobs
    assert channel.declare_exchange.await_args_list == [
        call("project.scan.jobs.v1", aio_pika.ExchangeType.DIRECT, durable=True),
        call("project.scan.dlx.v1", aio_pika.ExchangeType.DIRECT, durable=True),
    ]
    common = {"x-queue-type": "quorum", "x-max-length": 10, "x-overflow": "reject-publish"}
    assert channel.declare_queue.await_count == len(queues)
    for index, pool in enumerate(POOLS):
        key, name = f"scan.{pool}", f"project.scan.{pool}"
        declarations = channel.declare_queue.await_args_list
        assert declarations[2 * index] == call(name + ".dlq", durable=True, arguments=common)
        assert declarations[2 * index + 1] == call(
            name,
            durable=True,
            arguments={
                **common,
                "x-dead-letter-strategy": "at-least-once",
                "x-dead-letter-exchange": "project.scan.dlx.v1",
                "x-dead-letter-routing-key": key,
                "x-delivery-limit": 2,
                "x-message-ttl": 1200,
            },
        )
        queues[2 * index].bind.assert_awaited_once_with(dlx, routing_key=key)
        queues[2 * index + 1].bind.assert_awaited_once_with(jobs, routing_key=key)


@pytest.mark.parametrize(
    "broker,expected",
    [
        (Basic.Ack(), "confirmed"),
        (Basic.Nack(), "rejected"),
        (DeliveryError(None, Basic.Nack()), "rejected"),
        (DeliveryError(None, Basic.Return()), "unroutable"),
        (PublishError(SimpleNamespace(delivery=Basic.Return()), Basic.Return()), "unroutable"),
        (TimeoutError(), "unknown"),
        (ConnectionError(), "unknown"),
        (None, "unknown"),
    ],
)
async def test_publisher_classifies_confirms_and_publishes_persistent_identity(
    settings, envelope, broker, expected
):
    exchange = AsyncMock()
    connection = MagicMock()
    channel = connection.channel.return_value.__aenter__.return_value
    channel.declare_exchange = AsyncMock(side_effect=[exchange, AsyncMock()])
    exchange.publish.side_effect = [broker]
    async with amqp.open_publisher(connection, settings) as publisher:
        assert await publisher.publish(envelope, worker_pool=WorkerPool.code) == expected
    connection.channel.assert_called_once_with(publisher_confirms=True, on_return_raises=True)
    (packet,) = exchange.publish.await_args.args
    assert (packet.message_id, packet.delivery_mode, packet.content_type) == (
        f"{envelope.execution_id}:2",
        aio_pika.DeliveryMode.PERSISTENT,
        "application/json",
    )
    assert ProjectJobMessage.model_validate_json(packet.body) == envelope
    assert exchange.publish.await_args.kwargs == dict(
        routing_key="scan.code", mandatory=True, timeout=5
    )


@pytest.mark.parametrize("pool", [WorkerPool.secret, WorkerPool.dependencies, WorkerPool.image])
async def test_publisher_routes_new_worker_pools(settings, envelope, pool):
    exchange = AsyncMock()
    exchange.publish.return_value = Basic.Ack()
    publisher = amqp.RabbitJobPublisher(exchange, settings)

    assert await publisher.publish(envelope, worker_pool=pool) == "confirmed"
    assert exchange.publish.await_args.kwargs["routing_key"] == f"scan.{pool}"


async def test_missing_route_and_oversized_job_are_not_published(settings, envelope, monkeypatch):
    monkeypatch.delitem(amqp.ROUTES, WorkerPool.image)
    exchange = AsyncMock()
    publisher = amqp.RabbitJobPublisher(
        exchange, settings.model_copy(update={"max_message_bytes": 2})
    )
    assert await publisher.publish(envelope, worker_pool=WorkerPool.image) == "unroutable"
    assert await publisher.publish(envelope, worker_pool=WorkerPool.config) == "rejected"
    exchange.publish.assert_not_called()


@pytest.mark.parametrize(
    "problem", ["oversize", "duplicate", "extra", "generation", "bad_id", "content", "encoding"]
)
async def test_invalid_delivery_is_terminal_without_exposing_input(
    delivery, envelope, settings, problem, caplog
):
    match problem:
        case "oversize":
            delivery.body = b"private" * 1000
        case "duplicate":
            delivery.body = delivery.body[:-1] + b',"dispatch_generation":2}'
        case "extra":
            delivery.body = delivery.body[:-1] + b',"private":true}'
        case "generation":
            delivery.body = delivery.body.replace(b":2}", b":true}")
        case "bad_id":
            delivery.message_id = "private"
        case "content":
            delivery.content_type = "text/plain"
        case "encoding":
            delivery.body = b"\xff"
    handler = AsyncMock()
    await amqp.consume_delivery(delivery, handler, settings)
    delivery.reject.assert_awaited_once_with(requeue=False)
    delivery.ack.assert_not_called()
    handler.assert_not_called()
    assert "project_scan_invalid_envelope" in caplog.text
    assert "private" not in caplog.text


@pytest.mark.parametrize("verdict", ["ack", "reject", "requeue"])
async def test_manual_settlement_follows_handler_and_uses_basic_reject(
    delivery, envelope, settings, verdict, monkeypatch
):
    pause = AsyncMock()
    monkeypatch.setattr(amqp.asyncio, "sleep", pause)

    async def handle(message):
        assert message == envelope
        delivery.ack.assert_not_called()
        return verdict

    await amqp.consume_delivery(delivery, handle, settings)
    if verdict == "ack":
        delivery.ack.assert_awaited_once_with()
        delivery.reject.assert_not_called()
    else:
        delivery.reject.assert_awaited_once_with(requeue=verdict == "requeue")
        delivery.ack.assert_not_called()
    if verdict == "requeue":
        pause.assert_awaited_once_with(settings.requeue_delay)
    else:
        pause.assert_not_called()
    delivery.nack.assert_not_called()


async def test_cancelled_handler_leaves_delivery_unsettled(delivery, settings):
    with pytest.raises(asyncio.CancelledError):
        await amqp.consume_delivery(
            delivery, AsyncMock(side_effect=asyncio.CancelledError()), settings
        )
    delivery.ack.assert_not_called()
    delivery.reject.assert_not_called()


async def test_work_iterator_uses_configured_qos_and_manual_ack(settings, delivery):
    conn, worker = MagicMock(), AsyncMock()
    channel = conn.channel.return_value.__aenter__.return_value
    channel.set_qos = AsyncMock()
    queue = MagicMock()
    channel.get_queue = AsyncMock(return_value=queue)
    queue.iterator.return_value.__aenter__.return_value.__aiter__.return_value = [delivery]
    worker.handle.return_value = "ack"
    await amqp.consume_worker(conn, settings, WorkerPool.config, worker)
    channel.set_qos.assert_awaited_once_with(prefetch_count=3)
    channel.get_queue.assert_awaited_once_with("project.scan.config")
    queue.iterator.assert_called_once_with(no_ack=False)
    delivery.ack.assert_awaited_once()


async def test_all_dlqs_progress_without_workers_and_hold_valid_delivery_during_outage(
    envelope,
    delivery,
    settings,
    monkeypatch,
):
    store = AsyncMock(spec=ExecutionStore)
    config_done = asyncio.Event()
    retries = 0

    async def finalize(eid, generation, pool):
        nonlocal retries
        assert (eid, generation) == (envelope.execution_id, 2)
        if pool == WorkerPool.config:
            config_done.set()
            return "superseded"
        if pool == WorkerPool.code:
            if retries == 0:
                retries += 1
                raise RunStoreError("unavailable")
            assert config_done.is_set()
        return "finished"

    store.finalize_dead_letter.side_effect = finalize
    seen = set()

    async def consume(connection, options, name, handler, stop):
        seen.add(name)
        packet = AsyncMock(spec=AbstractIncomingMessage)
        packet.body, packet.message_id, packet.content_type = (
            delivery.body,
            delivery.message_id,
            delivery.content_type,
        )
        await amqp.consume_delivery(packet, handler, options)
        packet.ack.assert_awaited_once()
        packet.reject.assert_not_called()

    monkeypatch.setattr(amqp, "_consume", consume)
    async with asyncio.timeout(1):
        await amqp.consume_dead_letters(MagicMock(), settings, store)
    assert seen == {f"project.scan.{pool}.dlq" for pool in POOLS}
    handled_pools = {entry.args[2] for entry in store.finalize_dead_letter.await_args_list}
    assert handled_pools == set(WorkerPool)
    assert retries == 1 and store.finalize_dead_letter.await_count == len(POOLS) + 1
    store.claim.assert_not_called()


async def test_stop_cancels_intake_but_acks_inflight_delivery(settings, delivery):
    stop, receiving_closed = asyncio.Event(), asyncio.Event()
    connection, worker = MagicMock(), AsyncMock()
    channel = connection.channel.return_value.__aenter__.return_value
    queue = MagicMock()
    channel.get_queue = AsyncMock(return_value=queue)
    iterator = queue.iterator.return_value.__aenter__.return_value
    iterator.__aiter__.return_value = [delivery, delivery]

    async def close_iterator():
        receiving_closed.set()

    async def process(_message):
        stop.set()
        await receiving_closed.wait()
        return "ack"

    iterator.close = AsyncMock(side_effect=close_iterator)
    worker.handle.side_effect = process
    async with asyncio.timeout(1):
        await amqp.consume_worker(connection, settings, WorkerPool.code, worker, stop=stop)
    worker.handle.assert_awaited_once()
    delivery.ack.assert_awaited_once()
    iterator.close.assert_awaited_once()


async def test_topology_waits_for_policy_before_declaring(settings, monkeypatch):
    client, connection = MagicMock(), MagicMock()
    channel = connection.channel.return_value.__aenter__.return_value
    settings = settings.model_copy(
        update={
            "url": amqp.RabbitSettings(url="amqp://localhost/my%2Ftest", _env_file=None).url,
            "management_url": amqp.RabbitSettings(
                url="amqp://localhost/", management_url="http://localhost:15672", _env_file=None
            ).management_url,
        }
    )
    monkeypatch.setattr(amqp, "HTTPConnection", client)
    response = client.return_value.getresponse.return_value.__enter__.return_value
    response.status = 204

    async def declare(active_channel, _settings):
        assert active_channel is channel
        client.return_value.close.assert_called_once()

    monkeypatch.setattr(amqp, "declare_topology", declare)
    await amqp.prepare_topology(connection, settings, 1)
    assert client.return_value.request.call_args.args == (
        "PUT",
        "/api/policies/my%2Ftest/project-scan",
    )
    policy = json.loads(client.return_value.request.call_args.kwargs["body"])
    pattern = re.compile(policy.pop("pattern"))
    for pool in POOLS:
        assert pattern.search(f"project.scan.{pool}")
        assert not pattern.search(f"project.scan.{pool}.dlq")
    for name in ("projectXscan.code", "other.project.scan.code", "project.scan.unknown"):
        assert not pattern.search(name)
    assert policy == {
        "apply-to": "quorum_queues",
        "priority": 10,
        "definition": {
            "dead-letter-strategy": "at-least-once",
            "dead-letter-exchange": "project.scan.dlx.v1",
            "overflow": "reject-publish",
        },
    }
    response.status = 400
    connection.reset_mock()
    with pytest.raises(OSError, match="rabbitmq_policy_failed"):
        await amqp.prepare_topology(connection, settings, 1)
    connection.channel.assert_not_called()
