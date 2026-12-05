"""Structured log events for HTTP requests and retries."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import Iterator

from .context import correlation_id
from .errors import BazaarTIError, RateLimitError
from .requests import RequestSpec

_logger = logging.getLogger("bazaar_ti.transport")
logging.getLogger("bazaar_ti").addHandler(logging.NullHandler())


def log_retry(spec: RequestSpec, attempt: int, delay: float) -> float:
    """Log one retry without including request values, then return its delay."""
    if _logger.isEnabledFor(logging.DEBUG):
        correlation = correlation_id.get()
        _logger.debug(
            "Retrying HTTP operation",
            extra={
                "event_name": "http.retry",
                "operation": spec.operation or "http.request",
                "http_method": spec.method,
                "retry": attempt + 1,
                "retry_delay_ms": round(delay * 1000, 3),
                **({"correlation_id": correlation} if correlation else {}),
            },
        )
    return delay


@contextlib.contextmanager
def logged_http_operation(operation: str, spec: RequestSpec) -> Iterator[dict[str, int]]:
    """Emit one completion or failure event around an HTTP operation."""
    correlation = correlation_id.get()
    correlation_fields = {"correlation_id": correlation} if correlation else {}
    info_enabled = _logger.isEnabledFor(logging.INFO)
    debug_enabled = _logger.isEnabledFor(logging.DEBUG)
    warning_enabled = _logger.isEnabledFor(logging.WARNING)
    error_enabled = _logger.isEnabledFor(logging.ERROR)
    started = (
        time.perf_counter()
        if info_enabled or debug_enabled or warning_enabled or error_enabled
        else None
    )
    event: dict[str, int] = {}
    try:
        yield event
    except asyncio.CancelledError:
        if info_enabled and started is not None:
            _logger.info(
                "HTTP operation cancelled",
                extra={
                    "event_name": "http.operation",
                    "operation": spec.operation or operation,
                    "http_method": spec.method,
                    "duration_ms": round((time.perf_counter() - started) * 1000, 3),
                    "outcome": "cancelled",
                    "error_type": "CancelledError",
                    **correlation_fields,
                    **event,
                },
            )
        raise
    except Exception as exc:
        level = logging.WARNING if isinstance(exc, RateLimitError) else logging.ERROR
        if _logger.isEnabledFor(level) and started is not None:
            _logger.log(
                level,
                "HTTP operation failed",
                extra={
                    "event_name": "http.operation",
                    "operation": spec.operation or operation,
                    "http_method": spec.method,
                    "duration_ms": round((time.perf_counter() - started) * 1000, 3),
                    "outcome": "error",
                    "error_type": type(exc).__name__,
                    **(
                        {"error_code": exc.error_code}
                        if isinstance(exc, BazaarTIError) and exc.error_code is not None
                        else {}
                    ),
                    **(
                        {"http_status": exc.http_status}
                        if isinstance(exc, BazaarTIError) and exc.http_status is not None
                        else {}
                    ),
                    **correlation_fields,
                    **event,
                },
            )
            exc.__dict__["_bazaar_ti_logged"] = True
        raise
    else:
        if info_enabled and started is not None:
            _logger.info(
                "HTTP operation completed",
                extra={
                    "event_name": "http.operation",
                    "operation": spec.operation or operation,
                    "http_method": spec.method,
                    "duration_ms": round((time.perf_counter() - started) * 1000, 3),
                    "outcome": "success",
                    **correlation_fields,
                    **event,
                },
            )
