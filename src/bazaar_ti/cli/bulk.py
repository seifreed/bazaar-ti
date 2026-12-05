"""Bulk CLI input and dispatch."""

from __future__ import annotations

import codecs
import logging
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

from ..core.batch import threaded_map
from ..core.context import correlation_id
from ..core.errors import BazaarTIError, RateLimitError
from ..formats import render_batch
from ..services.base import SyncService
from ._common import Command, _call, _values
from .output import emit

_logger = logging.getLogger("bazaar_ti.cli.bulk")

NOT_ATTEMPTED = "not attempted: the batch stopped after the server rate-limited it"
"""What a bulk result says for a value the batch never got to.

Written into the output rather than left out of it, so the record of the run
names every input: a value that is simply absent reads like one that was
looked up and found nothing.
"""


@dataclass(frozen=True, slots=True)
class _BulkQuery:
    command: Command
    key: str
    fixed: tuple[tuple[str, Any], ...]
    values: tuple[str, ...]
    correlation_id: str
    concurrency: int


def run_bulk(client: SyncService, command: Command, args: Any, key: str) -> None:
    """Query values from an input file, preserving partial results on failure."""
    started = time.perf_counter()
    fixed = _values(command, args)
    fixed.pop(key, None)
    lines = _read_values(Path(args.input_file))
    typed = getattr(args, key, None)
    values = list(dict.fromkeys(([typed] if typed is not None else []) + lines))
    if not values:
        raise BazaarTIError(f"No values to query: {args.input_file} holds none.")

    query = _BulkQuery(
        command, key, tuple(fixed.items()), tuple(values), uuid4().hex, args.concurrency
    )
    results, limited = _query_values(client, query)
    limited_now = limited.is_set()
    skipped = sum(
        isinstance(result, dict) and result.get("error") == NOT_ATTEMPTED for result in results
    )
    failure_count, summary_enabled = _log_summary(results, query, started, limited_now, skipped)
    emit(render_batch(dict(zip(query.values, results, strict=True)), args.format), args)
    _raise_for_failures(failure_count, len(query.values), skipped, limited_now, summary_enabled)


def _query_values(
    client: SyncService,
    batch: _BulkQuery,
) -> tuple[list[Any], threading.Event]:
    limited = threading.Event()

    def run_one(value: str) -> Any:
        token = correlation_id.set(batch.correlation_id)
        try:
            if limited.is_set():
                return {"error": NOT_ATTEMPTED}
            try:
                return _call(client, batch.command, {batch.key: value, **dict(batch.fixed)})
            except RateLimitError as exc:
                limited.set()
                return {"error": str(exc)}
            except BazaarTIError as exc:
                return {"error": str(exc)}
        finally:
            correlation_id.reset(token)

    return threaded_map(run_one, batch.values, concurrency=batch.concurrency), limited


def _log_summary(
    results: list[Any],
    query: _BulkQuery,
    started: float,
    limited: bool,
    skipped: int,
) -> tuple[int, bool]:
    error_count = sum(isinstance(result, dict) and "error" in result for result in results)
    failure_count = error_count - skipped
    level = logging.WARNING if failure_count else logging.INFO
    summary_enabled = _logger.isEnabledFor(level)
    _logger.log(
        level,
        "Bulk lookup completed",
        extra={
            "event_name": "bulk.complete",
            "operation": "bulk.lookup",
            "correlation_id": query.correlation_id,
            "duration_ms": round((time.perf_counter() - started) * 1000, 3),
            "outcome": "rate_limited" if limited else "partial" if failure_count else "success",
            "item_count": len(query.values),
            "success_count": len(query.values) - error_count,
            "failure_count": failure_count,
            "skipped_count": skipped,
        },
    )
    return failure_count, summary_enabled


def _raise_for_failures(
    failure_count: int,
    total: int,
    skipped: int,
    limited: bool,
    summary_enabled: bool,
) -> None:
    if limited:
        error = BazaarTIError(
            f"Stopped: the server rate-limited this batch. {skipped} of "
            f"{total} values were not queried — wait for the limit to "
            "lift, then re-run with just those.",
            error_code="rate_limited",
            http_status=429,
        )
        if summary_enabled:
            error.__dict__["_bazaar_ti_logged"] = True
        raise error
    if failure_count:
        error = BazaarTIError(
            f"{failure_count} of {total} lookups failed.", error_code="bulk_failed"
        )
        if summary_enabled:
            error.__dict__["_bazaar_ti_logged"] = True
        raise error


def _read_values(path: Path) -> list[str]:
    """Read one value per line from UTF-8 or BOM-marked UTF-16 input."""
    raw = path.read_bytes()
    encoding = (
        "utf-16" if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)) else "utf-8-sig"
    )
    try:
        text = raw.decode(encoding)
    except UnicodeDecodeError as exc:
        raise BazaarTIError(f"{path} is not valid {encoding} text: {exc}") from exc
    values = [line.strip() for line in text.splitlines() if line.strip()]
    if any("\x00" in value for value in values):
        raise BazaarTIError(
            f"{path} read as {encoding} gave values containing NUL bytes; it is "
            "probably UTF-16 or UTF-32 without a byte-order mark. Re-save it as UTF-8."
        )
    return values
