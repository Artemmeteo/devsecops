import asyncio
import json
import os
from uuid import uuid4

import pytest
from faststream.rabbit import RabbitBroker, TestRabbitBroker
from pydantic import SecretStr

from secret_scanner.application.results import scan_result
from secret_scanner.domain.models import BackendIdentity, FileCoverage
from secret_scanner.tasks.api import retry_after_seconds
from secret_scanner.tasks.settings import TaskSettings
from secret_scanner.tasks.source import publish_batch
from secret_scanner.tasks.topology import TaskMessage, publish_confirmed, task_queue
from secret_scanner.tasks.worker import create_broker

BODY = json.dumps(
    {"request_id": "unit", "files": [{"path": "a.env", "content": 'password="Synthetic42!"'}]}
)


def settings(**changes):
    values = {
        "rabbit_url": SecretStr("amqp://guest:guest@localhost:5672/"),
        "database_url": SecretStr("postgresql://unused"),
    }
    return TaskSettings(**(values | changes))


class FakeStore:
    def __init__(self):
        self.rows = {}

    async def finish(self, task_id, status, started_at, result):
        self.rows.setdefault(task_id, (status, result))


def scan(request):
    coverage = tuple(FileCoverage(path=f.path, status="scanned") for f in request.files)
    return scan_result(
        request.request_id,
        coverage,
        (),
        BackendIdentity(name="custom", version="t", rules_version="r"),
        1,
    )


async def test_worker_stores_one_result_per_task_and_survives_redelivery():
    store = FakeStore()
    config = settings()
    broker = create_broker(config, scan, lambda: store)
    task_id = uuid4()
    async with TestRabbitBroker(broker) as test_broker:
        for _ in range(2):
            await test_broker.publish(
                TaskMessage(task_id=task_id, body=BODY), queue=task_queue(config)
            )
    assert list(store.rows) == [task_id]
    status, result = store.rows[task_id]
    assert status == "completed" and result["request_id"] == "unit"
    assert "Synthetic42!" not in json.dumps(result)


async def test_worker_does_not_ack_invalid_messages():
    store = FakeStore()
    config = settings()
    broker = create_broker(config, scan, lambda: store)
    async with TestRabbitBroker(broker) as test_broker:
        with pytest.raises(Exception, match="invalid_request"):
            await test_broker.publish(
                TaskMessage(task_id=uuid4(), body="not json"), queue=task_queue(config)
            )
    assert store.rows == {}


def test_bounded_queue_rejects_publishes_and_dead_letters_after_retries():
    arguments = task_queue(settings(queue_max_length=7)).arguments
    assert arguments["x-overflow"] == "reject-publish" and arguments["x-max-length"] == 7
    assert arguments["x-delivery-limit"] == 3
    assert arguments["x-dead-letter-routing-key"] == "scan.tasks.dlq"
    assert "x-max-length" not in task_queue(settings(bounded_queue=False)).arguments


def test_retry_after_estimates_time_to_drain_the_queue():
    assert retry_after_seconds(100, 2, 2, 0.2) == 5
    assert retry_after_seconds(0, 0, 2, 0.2) == 1
    assert retry_after_seconds(10_000, 1, 1, 5) == 60


@pytest.mark.integration
@pytest.mark.skipif(not os.environ.get("SECRET_SCANNER_TEST_DOCKER"), reason="Docker opt-in")
async def test_full_queue_rejects_publish_and_source_backs_off_without_losing_tasks():
    from testcontainers.rabbitmq import RabbitMqContainer

    with RabbitMqContainer("rabbitmq:4.1-management-alpine") as container:
        params = container.get_connection_params()
        url = f"amqp://guest:guest@{params.host}:{params.port}/"
        config = settings(rabbit_url=SecretStr(url), queue="it.tasks", queue_max_length=3)
        broker = RabbitBroker(url)
        await broker.connect()
        await broker.declare_queue(task_queue(config))
        accepted = 0
        while await publish_confirmed(
            broker, config.queue, TaskMessage(task_id=uuid4(), body=BODY)
        ):
            accepted += 1
        queue = await broker.declare_queue(task_queue(config))
        assert 3 <= accepted <= 4
        received = []

        async def drain():
            while len(received) < accepted + 10:
                message = await queue.get(fail=False)
                if message is None:
                    await asyncio.sleep(0.05)
                    continue
                received.append(message.message_id)
                await message.ack()

        consumer = asyncio.create_task(drain())
        summary = await publish_batch(broker, config, iter([BODY] * 10))
        await asyncio.wait_for(consumer, timeout=30)
        await broker.stop()
    assert summary["published"] == 10 and summary["rejected"] > 0
    assert len(set(received)) == accepted + 10
