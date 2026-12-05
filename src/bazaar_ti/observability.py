"""Opt-in logging configuration for the CLI and application integrators."""

from __future__ import annotations

import json
import logging
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

_correlation_id: ContextVar[str | None] = ContextVar("bazaar_ti_correlation_id", default=None)

_FIELDS = (
    "event_name",
    "operation",
    "correlation_id",
    "http_method",
    "http_status",
    "download_bytes",
    "duration_ms",
    "outcome",
    "error_type",
    "error_code",
    "retry",
    "retry_delay_ms",
    "item_count",
    "success_count",
    "failure_count",
    "skipped_count",
)


class JsonFormatter(logging.Formatter):
    """Render safe, structured fields without serializing arbitrary log context."""

    def format(self, record: logging.LogRecord) -> str:
        event: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "message": record.getMessage(),
            "logger": record.name,
        }
        for field in _FIELDS:
            if hasattr(record, field):
                event[field] = getattr(record, field)
        return json.dumps(event, ensure_ascii=True)


class TextFormatter(logging.Formatter):
    """Render safe contextual fields without allowing multiline log injection."""

    def format(self, record: logging.LogRecord) -> str:
        message = record.getMessage().replace("\r", "\\r").replace("\n", "\\n")
        context = " ".join(
            f"{field}={getattr(record, field)!r}" for field in _FIELDS if hasattr(record, field)
        )
        return f"{record.levelname} {record.name}: {message}" + (f" {context}" if context else "")


class _TextCliErrorFilter(logging.Filter):
    """Leave detailed CLI error presentation to its existing terminal message."""

    def filter(self, record: logging.LogRecord) -> bool:
        return not (
            record.name == "bazaar_ti.transport"
            and getattr(record, "event_name", None) == "http.operation"
            and getattr(record, "outcome", None) == "error"
        )


def configure_logging(level: str = "WARNING", fmt: str = "text") -> None:
    """Configure package logs on stderr; library users may configure logging themselves."""
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter() if fmt == "json" else TextFormatter())
    if fmt == "text":
        handler.addFilter(_TextCliErrorFilter())
    logger = logging.getLogger("bazaar_ti")
    logger.handlers.clear()
    logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False
