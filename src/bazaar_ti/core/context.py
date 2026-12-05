"""Per-operation context shared across sync threads and async tasks."""

from __future__ import annotations

from contextvars import ContextVar

correlation_id: ContextVar[str | None] = ContextVar("bazaar_ti_correlation_id", default=None)
