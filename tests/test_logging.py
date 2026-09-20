"""Проверить контракт структурированных логов."""

import json
import logging

from agenticsec.logging_config import REQUEST_ID, JsonFormatter, RequestIdFilter


def test_json_formatter_adds_request_context() -> None:
    """Проверить обязательные поля JSON-лога."""
    record = logging.LogRecord(
        name="agenticsec.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Проверка %s",
        args=("лога",),
        exc_info=None,
    )
    token = REQUEST_ID.set("request-123")
    try:
        RequestIdFilter().filter(record)
        payload = json.loads(JsonFormatter().format(record))
    finally:
        REQUEST_ID.reset(token)

    assert payload["level"] == "INFO"
    assert payload["logger"] == "agenticsec.test"
    assert payload["request_id"] == "request-123"
    assert payload["message"] == "Проверка лога"
    assert payload["timestamp"].endswith("+00:00")
