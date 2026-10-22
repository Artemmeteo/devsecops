from uuid import UUID

from aio_pika.exceptions import DeliveryError
from faststream.rabbit import QueueType, RabbitBroker, RabbitQueue
from pydantic import Field

from secret_scanner.domain.base import ValueModel
from secret_scanner.tasks.settings import TaskSettings


class TaskMessage(ValueModel):
    task_id: UUID
    body: str = Field(repr=False)


def dead_letter_queue(settings: TaskSettings) -> RabbitQueue:
    return RabbitQueue(settings.queue + ".dlq", queue_type=QueueType.QUORUM, durable=True)


def task_queue(settings: TaskSettings) -> RabbitQueue:
    dead_letters = settings.queue + ".dlq"
    if settings.bounded_queue:
        return RabbitQueue(
            settings.queue,
            queue_type=QueueType.QUORUM,
            durable=True,
            arguments={
                "x-delivery-limit": settings.delivery_limit,
                "x-dead-letter-exchange": "",
                "x-dead-letter-routing-key": dead_letters,
                "x-max-length": settings.queue_max_length,
                "x-overflow": "reject-publish",
            },
        )
    return RabbitQueue(
        settings.queue,
        queue_type=QueueType.QUORUM,
        durable=True,
        arguments={
            "x-delivery-limit": settings.delivery_limit,
            "x-dead-letter-exchange": "",
            "x-dead-letter-routing-key": dead_letters,
        },
    )


async def publish_confirmed(broker: RabbitBroker, queue: str, message: TaskMessage) -> bool:
    try:
        await broker.publish(message, queue=queue, message_id=str(message.task_id), persist=True)
    except DeliveryError:
        return False
    return True
