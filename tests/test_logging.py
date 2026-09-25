import json
import logging

from agenticsec.logging_config import REQUEST_ID, JsonFormatter, RequestIdFilter


def test_json_formatter_adds_request_context() -> None:
    """Check the required fields of a JSON log."""
    record = logging.LogRecord(
        name="agenticsec.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Message %s",
        args=("value",),
        exc_info=None,
    )
    token = REQUEST_ID.set("request-123")
    try:
        RequestIdFilter().filter(record)
    finally:
        REQUEST_ID.reset(token)
    payload = json.loads(JsonFormatter().format(record))

    assert payload["level"] == "INFO"
    assert payload["logger"] == "agenticsec.test"
    assert payload["request_id"] == "request-123"
    assert payload["message"] == "Message value"
    assert payload["timestamp"].endswith("+00:00")
