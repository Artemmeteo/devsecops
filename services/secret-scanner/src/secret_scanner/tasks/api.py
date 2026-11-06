import math
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import UUID, uuid4

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from faststream.rabbit import RabbitBroker

from secret_scanner.presentation.http.app import invalid_request_handler
from secret_scanner.presentation.http.dto import InvalidRequestError, parse_process_request
from secret_scanner.tasks.settings import TaskSettings
from secret_scanner.tasks.store import TaskStore
from secret_scanner.tasks.topology import (
    TaskMessage,
    dead_letter_queue,
    publish_confirmed,
    task_queue,
)

PAGE = Path(__file__).with_name("index.html")


def retry_after_seconds(depth: int, consumers: int, concurrency: int, task_seconds: float) -> int:
    return min(60, max(1, math.ceil(depth * task_seconds / (max(consumers, 1) * concurrency))))


def create_task_app(settings: TaskSettings | None = None) -> FastAPI:
    config = settings or TaskSettings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
        broker = RabbitBroker(config.rabbit_url.get_secret_value())
        await broker.connect()
        await broker.declare_queue(dead_letter_queue(config))
        await broker.declare_queue(task_queue(config))
        app.state.broker = broker
        app.state.store = await TaskStore.connect(config.database_url.get_secret_value())
        yield
        await broker.stop()
        await app.state.store.close()

    app = FastAPI(title="Secret scanner tasks", lifespan=lifespan)
    app.add_exception_handler(InvalidRequestError, invalid_request_handler)

    async def retry_after() -> int:
        queue = await app.state.broker.declare_queue(task_queue(config))
        task_seconds = await app.state.store.mean_seconds() or max(config.inference_delay, 1.0)
        return retry_after_seconds(
            config.queue_max_length,
            queue.declaration_result.consumer_count,
            config.concurrency,
            task_seconds,
        )

    @app.get("/", response_class=HTMLResponse)
    async def page() -> HTMLResponse:
        return HTMLResponse(PAGE.read_text(encoding="utf-8"))

    @app.get("/healthz")
    async def health() -> dict[str, str]:
        return {"status": "alive"}

    @app.post("/api/v1/tasks", status_code=202)
    async def submit(request: Request) -> JSONResponse:
        body = await request.body()
        parse_process_request(body)
        task_id = uuid4()
        message = TaskMessage(task_id=task_id, body=body.decode())
        if not await publish_confirmed(app.state.broker, config.queue, message):
            return JSONResponse(
                {"code": "scan_overloaded", "message": "Scan overloaded"},
                status_code=503,
                headers={"Retry-After": str(await retry_after())},
            )
        await app.state.store.queued(task_id)
        return JSONResponse(
            {"task_id": str(task_id), "status": "queued"},
            status_code=202,
            headers={"Location": f"/api/v1/tasks/{task_id}"},
        )

    @app.get("/api/v1/tasks/{task_id}")
    async def status(task_id: UUID) -> JSONResponse:
        record = await app.state.store.get(task_id)
        if record is None:
            return JSONResponse({"code": "task_not_found"}, status_code=404)
        return JSONResponse(dict(record))

    return app
