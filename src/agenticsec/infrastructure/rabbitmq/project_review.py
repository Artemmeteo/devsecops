"""RabbitMQ topology and job transport for Project Review."""

import asyncio
import json
from base64 import b64encode
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from http.client import HTTPConnection, HTTPSConnection
from time import time_ns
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

from agenticsec.application.ports.project_review import (
    ReviewExecutionStore,
    ReviewJobMessage,
    ReviewPublishOutcome,
    ReviewStoreError,
)
from agenticsec.application.ports.project_review_telemetry import (
    NO_TELEMETRY,
    DeadLetterObservation,
    DeliveryObservation,
    Disposition,
    ProjectReviewTelemetry,
    track,
)
from agenticsec.config import RabbitSettings
from agenticsec.services.project_review_worker import ProjectReviewWorker

JOBS = "project.review.jobs.v1"
DLX = "project.review.dlx.v1"
QUEUE = "project.review"
DLQ = "project.review.dlq"
ROUTING_KEY = "review"
PUBLISHED_AT_HEADER = "x-review-published-at-ms"
_CONTENT_TYPE = "application/json"


def _put_dead_letter_policy(settings: RabbitSettings, timeout: float) -> None:
    origin = settings.management_url
    if origin is None:
        raise ValueError("rabbitmq_management_url_required")
    vhost = unquote((settings.url.path or "/")[1:]) or "/"
    login = unquote(settings.url.username or "guest")
    password = unquote(settings.url.password or "guest")
    credentials = b64encode(f"{login}:{password}".encode()).decode("ascii")
    body = json.dumps(
        {
            "pattern": r"^project\.review$",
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
            f"/api/policies/{quote(vhost, safe='')}/project-review",
            body=body,
            headers={"Authorization": f"Basic {credentials}", "Content-Type": _CONTENT_TYPE},
        )
        with connection.getresponse() as response:
            if response.status not in (201, 204):
                raise OSError("rabbitmq_review_policy_failed")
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
    common = {
        "x-queue-type": "quorum",
        "x-max-length": settings.queue_max_length,
        "x-overflow": "reject-publish",
    }
    dead = await channel.declare_queue(DLQ, durable=True, arguments=common)
    await dead.bind(dlx, routing_key=ROUTING_KEY)
    queue = await channel.declare_queue(
        QUEUE,
        durable=True,
        arguments={
            **common,
            "x-message-ttl": settings.queue_ttl_ms,
            "x-delivery-limit": settings.delivery_limit,
            "x-dead-letter-exchange": DLX,
            "x-dead-letter-routing-key": ROUTING_KEY,
            "x-dead-letter-strategy": "at-least-once",
        },
    )
    await queue.bind(jobs, routing_key=ROUTING_KEY)
    return jobs


def message_id(message: ReviewJobMessage) -> str:
    return f"{message.review_id}:{message.dispatch_generation}"


class RabbitReviewPublisher:
    def __init__(self, exchange: AbstractExchange, settings: RabbitSettings) -> None:
        self._exchange = exchange
        self._settings = settings

    async def publish(self, message: ReviewJobMessage) -> ReviewPublishOutcome:
        body = message.model_dump_json().encode("utf-8")
        if len(body) > self._settings.max_message_bytes:
            return "rejected"
        delivery = aio_pika.Message(
            body,
            message_id=message_id(message),
            headers={PUBLISHED_AT_HEADER: time_ns() // 1_000_000},
            content_type=_CONTENT_TYPE,
            delivery_mode=aio_pika.DeliveryMode.PERSISTENT,
        )
        try:
            async with asyncio.timeout(self._settings.confirm_timeout):
                frame = await self._exchange.publish(
                    delivery,
                    routing_key=ROUTING_KEY,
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
async def open_review_publisher(
    connection: AbstractConnection, settings: RabbitSettings
) -> AsyncIterator[RabbitReviewPublisher]:
    async with connection.channel(publisher_confirms=True, on_return_raises=True) as channel:
        yield RabbitReviewPublisher(await declare_topology(channel, settings), settings)


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate_field")
    return fields


def decode_review_delivery(
    delivery: AbstractIncomingMessage, settings: RabbitSettings
) -> ReviewJobMessage:
    if len(delivery.body) > settings.max_message_bytes or delivery.content_type != _CONTENT_TYPE:
        raise ValueError("invalid_review_envelope")
    try:
        # Check duplicate keys before validating the UUID in Pydantic's strict JSON mode.
        json.loads(delivery.body.decode("utf-8"), object_pairs_hook=_unique_fields)
        message = ReviewJobMessage.model_validate_json(delivery.body)
    except ValueError, RecursionError:
        raise ValueError("invalid_review_envelope") from None
    if delivery.message_id != message_id(message):
        raise ValueError("invalid_review_message_id")
    return message


type Handler = Callable[[ReviewJobMessage], Awaitable[Disposition | None]]


def _publish_to_receive_ms(delivery: AbstractIncomingMessage) -> int | None:
    if delivery.redelivered is not False:
        return None
    published = (delivery.headers or {}).get(PUBLISHED_AT_HEADER)
    now = time_ns() // 1_000_000
    if type(published) is int and 0 < published <= now:
        return now - published
    return None


async def consume_delivery(
    delivery: AbstractIncomingMessage,
    handler: Handler,
    settings: RabbitSettings,
    *,
    telemetry: ProjectReviewTelemetry = NO_TELEMETRY,
) -> None:
    try:
        message = decode_review_delivery(delivery, settings)
    except ValueError:
        await delivery.reject(requeue=False)
        return
    with track(
        lambda: telemetry.delivery(
            review_id=message.review_id,
            dispatch_generation=message.dispatch_generation,
            publish_to_receive_ms=_publish_to_receive_ms(delivery),
        ),
        DeliveryObservation(),
    ) as span:
        disposition = await handler(message)
        span.disposition = disposition
        if disposition == "ack":
            await delivery.ack()
        elif disposition == "reject":
            await delivery.reject(requeue=False)
        elif disposition == "requeue":
            await asyncio.sleep(settings.requeue_delay)
            await delivery.reject(requeue=True)


async def _consume(
    connection: AbstractConnection,
    settings: RabbitSettings,
    name: str,
    handler: Handler,
    stop: asyncio.Event,
    telemetry: ProjectReviewTelemetry = NO_TELEMETRY,
) -> None:
    async with connection.channel(publisher_confirms=False) as channel:
        await declare_topology(channel, settings)
        await channel.set_qos(prefetch_count=settings.prefetch)
        queue = await channel.get_queue(name)
        async with queue.iterator(no_ack=False) as deliveries:

            async def close_on_stop() -> None:
                await stop.wait()
                await deliveries.close()

            async with asyncio.TaskGroup() as group:
                closing = group.create_task(close_on_stop())
                try:
                    async for delivery in deliveries:
                        if stop.is_set():
                            break
                        await consume_delivery(delivery, handler, settings, telemetry=telemetry)
                finally:
                    if not stop.is_set():
                        closing.cancel()


async def consume_worker(
    connection: AbstractConnection,
    settings: RabbitSettings,
    worker: ProjectReviewWorker,
    *,
    stop: asyncio.Event,
    telemetry: ProjectReviewTelemetry = NO_TELEMETRY,
) -> None:
    await _consume(connection, settings, QUEUE, worker.handle, stop, telemetry)


async def consume_dead_letters(
    connection: AbstractConnection,
    settings: RabbitSettings,
    store: ReviewExecutionStore,
    *,
    stop: asyncio.Event,
    telemetry: ProjectReviewTelemetry = NO_TELEMETRY,
) -> None:
    async def finalize(message: ReviewJobMessage) -> Disposition | None:
        while not stop.is_set():
            try:
                with track(
                    lambda: telemetry.dlq(
                        review_id=message.review_id, dispatch_generation=message.dispatch_generation
                    ),
                    DeadLetterObservation(),
                ) as span:
                    outcome = await store.finalize_dead_letter(message)
                    span.finalization = outcome
            except ReviewStoreError, OSError:
                pass  # Keep the unsettled delivery until storage recovers or the consumer stops.
            else:
                if outcome in ("finished", "failed", "superseded"):
                    return "ack"
                if outcome == "invalid_delivery":
                    return "reject"
            try:
                async with asyncio.timeout(settings.requeue_delay):
                    await stop.wait()
            except TimeoutError:
                pass
        # Channel closure returns this unsettled delivery to RabbitMQ.
        return None

    await _consume(connection, settings, DLQ, finalize, stop, telemetry)
