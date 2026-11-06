import asyncio
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from faststream import AckPolicy
from faststream.rabbit import Channel, RabbitBroker

from secret_scanner.domain.models import ScanRequest, ScanResult
from secret_scanner.presentation.http.dto import ProcessResponseDTO, parse_process_request
from secret_scanner.tasks.settings import TaskSettings
from secret_scanner.tasks.store import TaskStore
from secret_scanner.tasks.topology import TaskMessage, dead_letter_queue, task_queue

if TYPE_CHECKING:
    from faststream.asgi import AsgiFastStream

    from secret_scanner.bootstrap.runtime import Runtime


class WorkerState:
    scan: Callable[[ScanRequest], ScanResult]
    store: TaskStore
    runtime: Runtime


def create_broker(
    settings: TaskSettings,
    scan: Callable[[ScanRequest], ScanResult],
    store: Callable[[], TaskStore],
) -> RabbitBroker:
    broker = RabbitBroker(
        settings.rabbit_url.get_secret_value(), graceful_timeout=settings.graceful_timeout
    )
    executor = ThreadPoolExecutor(max_workers=settings.concurrency, thread_name_prefix="task")

    def infer(request: ScanRequest) -> ScanResult:
        if settings.inference_delay:
            time.sleep(settings.inference_delay)
        return scan(request)

    @broker.subscriber(
        task_queue(settings),
        channel=Channel(prefetch_count=settings.concurrency),
        ack_policy=AckPolicy.NACK_ON_ERROR,
    )
    async def handle(message: TaskMessage) -> None:
        started = datetime.now(UTC)
        request = parse_process_request(message.body.encode())
        result = await asyncio.get_running_loop().run_in_executor(executor, infer, request)
        response = ProcessResponseDTO.from_domain(result).model_dump(mode="json")
        await store().finish(message.task_id, result.status, started, response)

    return broker


def create_app() -> AsgiFastStream:
    from faststream.asgi import AsgiFastStream, make_ping_asgi

    from secret_scanner.application.use_cases.scan import ScanService
    from secret_scanner.bootstrap.runtime import load_runtime
    from secret_scanner.bootstrap.settings import load_settings

    settings = TaskSettings()
    state = WorkerState()
    broker = create_broker(settings, lambda request: state.scan(request), lambda: state.store)

    async def startup() -> None:
        state.runtime = await asyncio.to_thread(load_runtime, load_settings())
        state.scan = ScanService(state.runtime.backend).execute
        state.store = await TaskStore.connect(settings.database_url.get_secret_value())

    async def declare_dead_letters() -> None:
        await broker.declare_queue(dead_letter_queue(settings))

    async def shutdown() -> None:
        await state.store.close()
        state.runtime.close()

    return AsgiFastStream(
        broker,
        asgi_routes=[("/healthz", make_ping_asgi(broker, timeout=5))],
        on_startup=[startup],
        after_startup=[declare_dead_letters],
        after_shutdown=[shutdown],
    )
