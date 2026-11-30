"""RabbitMQ transport for Project Scan v1."""

import asyncio
import json
import logging
import re
import sys
from base64 import b64encode
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from http.client import HTTPConnection, HTTPSConnection
from urllib.parse import quote, unquote

import aio_pika
from aio_pika.abc import (
    AbstractChannel,
    AbstractConnection,
    AbstractExchange,
    AbstractIncomingMessage,
)
from aio_pika.exceptions import CONNECTION_EXCEPTIONS, DeliveryError, PublishError
from pamqp.commands import Basic

from agenticsec.application.ports.project_execution import ExecutionStore
from agenticsec.config import RabbitSettings as RabbitSettings
from agenticsec.project_runs.jobs import WorkerPool
from agenticsec.project_runs.outbox import ProjectJobMessage, PublishOutcome
from agenticsec.services.project_worker import (
    DeliveryDisposition,
    ProjectDeadLetterHandler,
    ProjectWorker,
)

JOBS = "project.scan.jobs.v1"
DLX = "project.scan.dlx.v1"
_LOG = logging.getLogger(__name__)


@dataclass(frozen=True)
class Route:
    key: str
    queue: str

    @property
    def dlq(self) -> str:
        return self.queue + ".dlq"


ROUTES = {
    WorkerPool.code: Route("scan.code", "project.scan.code"),
    WorkerPool.config: Route("scan.config", "project.scan.config"),
    WorkerPool.secret: Route("scan.secret", "project.scan.secret"),
    WorkerPool.dependencies: Route("scan.dependencies", "project.scan.dependencies"),
    WorkerPool.image: Route("scan.image", "project.scan.image"),
}


def _put_dead_letter_policy(settings: RabbitSettings, timeout: float) -> None:
    origin = settings.management_url
    if origin is None:
        raise ValueError("rabbitmq_management_url_required")
    vhost = unquote((settings.url.path or "/")[1:]) or "/"
    login = unquote(settings.url.username or "guest")
    password = unquote(settings.url.password or "guest")
    credentials = b64encode(f"{login}:{password}".encode()).decode("ascii")
    queue_names = "|".join(re.escape(route.queue) for route in ROUTES.values())
    body = json.dumps(
        {
            "pattern": f"^({queue_names})$",
            "apply-to": "quorum_queues",
            "priority": 10,
            "definition": {
                "dead-letter-strategy": "at-least-once",
                "dead-letter-exchange": DLX,
                "overflow": "reject-publish",
            },
        }
    ).encode()
    client = HTTPSConnection if origin.scheme == "https" else HTTPConnection
    connection = client(origin.host, origin.port, timeout=timeout)
    try:
        connection.request(
            "PUT",
            f"/api/policies/{quote(vhost, safe='')}/project-scan",
            body=body,
            headers={"Authorization": f"Basic {credentials}", "Content-Type": "application/json"},
        )
        with connection.getresponse() as response:
            if response.status not in (201, 204):
                raise OSError("rabbitmq_policy_failed")
    finally:
        connection.close()


async def prepare_topology(
    connection: AbstractConnection, settings: RabbitSettings, request_deadline: float
) -> None:
    await asyncio.to_thread(_put_dead_letter_policy, settings, request_deadline)
    async with connection.channel(publisher_confirms=False) as channel:
        await declare_topology(channel, settings)


async def declare_topology(channel: AbstractChannel, settings: RabbitSettings) -> AbstractExchange:
    jobs = await channel.declare_exchange(JOBS, aio_pika.ExchangeType.DIRECT, durable=True)
    dlx = await channel.declare_exchange(DLX, aio_pika.ExchangeType.DIRECT, durable=True)
    for route in ROUTES.values():
        common = {
            "x-queue-type": "quorum",
            "x-max-length": settings.queue_max_length,
            "x-overflow": "reject-publish",
        }
        dead = await channel.declare_queue(route.dlq, durable=True, arguments=common)
        await dead.bind(dlx, routing_key=route.key)
        queue = await channel.declare_queue(
            route.queue,
            durable=True,
            arguments={
                **common,
                "x-message-ttl": settings.queue_ttl_ms,
                "x-delivery-limit": settings.delivery_limit,
                "x-dead-letter-exchange": DLX,
                "x-dead-letter-routing-key": route.key,
                "x-dead-letter-strategy": "at-least-once",
            },
        )
        await queue.bind(jobs, routing_key=route.key)
    return jobs


def message_id(message: ProjectJobMessage) -> str:
    return f"{message.execution_id}:{message.dispatch_generation}"


class RabbitJobPublisher:
    def __init__(self, exchange: AbstractExchange, settings: RabbitSettings) -> None:
        self._exchange = exchange
        self._settings = settings

    async def publish(
        self, message: ProjectJobMessage, *, worker_pool: WorkerPool
    ) -> PublishOutcome:
        route = ROUTES.get(worker_pool)
        if route is None:
            return "unroutable"
        body = message.model_dump_json().encode("utf-8")
        if len(body) > self._settings.max_message_bytes:
            return "rejected"
        delivery = aio_pika.Message(
            body,
            message_id=message_id(message),
            content_type="application/json",
            delivery_mode=aio_pika.DeliveryMode.PERSISTENT,
        )
        try:
            async with asyncio.timeout(self._settings.confirm_timeout):
                frame = await self._exchange.publish(
                    delivery,
                    routing_key=route.key,
                    mandatory=True,
                    timeout=self._settings.confirm_timeout,
                )
        except PublishError:
            return "unroutable"
        except DeliveryError as exc:
            frame = exc.frame
        except CONNECTION_EXCEPTIONS:
            return "unknown"
        if isinstance(frame, Basic.Ack):
            return "confirmed"
        if isinstance(frame, (Basic.Nack, Basic.Reject)):
            return "rejected"
        if isinstance(frame, Basic.Return):
            return "unroutable"
        return "unknown"


@asynccontextmanager
async def open_publisher(
    connection: AbstractConnection, settings: RabbitSettings
) -> AsyncIterator[RabbitJobPublisher]:
    async with connection.channel(publisher_confirms=True, on_return_raises=True) as channel:
        yield RabbitJobPublisher(await declare_topology(channel, settings), settings)


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate_field")
    return fields


type Handler = Callable[[ProjectJobMessage], Awaitable[DeliveryDisposition]]


def _decode(delivery: AbstractIncomingMessage, settings: RabbitSettings) -> ProjectJobMessage:
    if (
        len(delivery.body) > settings.max_message_bytes
        or delivery.content_type != "application/json"
    ):
        raise ValueError("invalid_envelope")
    envelope = ProjectJobMessage.model_validate(
        json.loads(delivery.body.decode("utf-8"), object_pairs_hook=_unique_fields)
    )
    if delivery.message_id != message_id(envelope):
        raise ValueError("invalid_message_id")
    return envelope


async def consume_delivery(
    delivery: AbstractIncomingMessage, handler: Handler, settings: RabbitSettings
) -> None:
    try:
        envelope = _decode(delivery, settings)
    except ValueError, RecursionError:
        _LOG.warning("project_scan_invalid_envelope")
        await delivery.reject(requeue=False)
        return

    disposition = await handler(envelope)
    match disposition:
        case "ack":
            await delivery.ack()
        case "requeue":
            # Basic.Reject counts failed deliveries towards the work queue's delivery limit.
            await asyncio.sleep(settings.requeue_delay)
            await delivery.reject(requeue=True)
        case "reject":
            _LOG.warning("project_scan_invalid_delivery")
            await delivery.reject(requeue=False)


async def _consume(
    connection: AbstractConnection,
    settings: RabbitSettings,
    name: str,
    handler: Handler,
    stop: asyncio.Event,
) -> None:
    async with connection.channel(publisher_confirms=False) as channel:
        await declare_topology(channel, settings)
        await channel.set_qos(prefetch_count=settings.prefetch)
        queue = await channel.get_queue(name)
        async with queue.iterator(no_ack=False) as deliveries:

            async def stop_receiving() -> None:
                await stop.wait()
                await deliveries.close()

            async with asyncio.TaskGroup() as group:
                closing = group.create_task(stop_receiving())
                try:
                    async for delivery in deliveries:
                        if stop.is_set():
                            break
                        await consume_delivery(delivery, handler, settings)
                finally:
                    if not stop.is_set():
                        closing.cancel()


async def consume_worker(
    connection: AbstractConnection,
    settings: RabbitSettings,
    pool: WorkerPool,
    worker: ProjectWorker,
    *,
    stop: asyncio.Event | None = None,
) -> None:
    await _consume(connection, settings, ROUTES[pool].queue, worker.handle, stop or asyncio.Event())


async def consume_dead_letters(
    connection: AbstractConnection,
    settings: RabbitSettings,
    store: ExecutionStore,
    *,
    stop: asyncio.Event | None = None,
) -> None:
    stop = stop or asyncio.Event()
    async with asyncio.TaskGroup() as group:
        for pool, route in ROUTES.items():
            finalizer = ProjectDeadLetterHandler(store, pool)
            group.create_task(
                _consume(
                    connection,
                    settings,
                    route.dlq,
                    _durable_finalizer(finalizer, settings.requeue_delay),
                    stop,
                )
            )


def _durable_finalizer(finalizer: ProjectDeadLetterHandler, delay: float) -> Handler:
    async def finalize(message: ProjectJobMessage) -> DeliveryDisposition:
        # Keep this DLQ delivery unacknowledged throughout a database outage.
        while True:
            outcome = await finalizer.handle_dead_letter(message)
            if outcome != "requeue":
                return outcome
            await asyncio.sleep(delay)

    return finalize


if __name__ == "__main__":
    from agenticsec.bootstrap.project_pipeline import main

    sys.exit(main(["dlq"]))
