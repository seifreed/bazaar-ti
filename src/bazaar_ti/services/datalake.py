"""Client functions for abuse.ch datalake batch archives.

These are public ZIP archives (password ``infected``) published per hour and per
day; they need no Auth-Key. Example name: ``2026-07-24.zip`` (daily) — see the
directory listings under https://datalake.abuse.ch/.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ..core.config import DATALAKE_URL, DEFAULT_RETRIES, DEFAULT_TIMEOUT
from ..core.errors import BazaarTIError
from ..core.requests import RequestSpec, path_segment
from ..core.transport import Transport

MALWAREBAZAAR = "malware-bazaar"
URLHAUS = "urlhaus"
DATASETS = (MALWAREBAZAAR, URLHAUS)

DAILY = "daily"
HOURLY = "hourly"
PERIODS = (DAILY, HOURLY)


@dataclass(frozen=True, slots=True)
class BatchOptions:
    """Transport settings for a datalake download."""

    timeout: float = DEFAULT_TIMEOUT
    retries: int = DEFAULT_RETRIES
    base_url: str = DATALAKE_URL


def _spec(dataset: str, period: str, name: str) -> RequestSpec:
    """Build the archive path, refusing segments that address a directory."""
    segments = {"dataset": dataset, "period": period, "name": name}
    for label, value in segments.items():
        if not value.strip():
            raise BazaarTIError(f"Datalake {label} is required (got {value!r}).")
    for label, value, allowed in (("dataset", dataset, DATASETS), ("period", period, PERIODS)):
        if value not in allowed:
            raise BazaarTIError(
                f"Unknown datalake {label} {value!r}; expected one of {', '.join(allowed)}."
            )
    parts = "/".join(path_segment(value) for value in segments.values())
    return RequestSpec(method="GET", path=parts, operation="datalake.download")


def _transport(options: BatchOptions | None) -> Transport:
    opts = options or BatchOptions()
    return Transport(opts.base_url, "", timeout=opts.timeout, retries=opts.retries)


def download_batch(
    dataset: str,
    period: str,
    name: str,
    options: BatchOptions | None = None,
) -> bytes:
    """Download a datalake batch archive synchronously."""
    transport = _transport(options)
    try:
        return transport.request_download_sync(_spec(dataset, period, name))
    finally:
        transport.close()


def download_batch_to_file(
    dataset: str,
    period: str,
    name: str,
    dest: Path,
    options: BatchOptions | None = None,
) -> int:
    """Stream a batch archive to ``dest`` and return the bytes written."""
    transport = _transport(options)
    try:
        return transport.stream_download_sync(_spec(dataset, period, name), dest)
    finally:
        transport.close()


async def download_batch_async(
    dataset: str,
    period: str,
    name: str,
    options: BatchOptions | None = None,
) -> bytes:
    """Download a datalake batch archive asynchronously."""
    transport = _transport(options)
    try:
        return await transport.request_download(_spec(dataset, period, name))
    finally:
        await transport.aclose()


async def download_batch_to_file_async(
    dataset: str,
    period: str,
    name: str,
    dest: Path,
    options: BatchOptions | None = None,
) -> int:
    """Async twin of :func:`download_batch_to_file`, returning bytes written."""
    transport = _transport(options)
    try:
        return await transport.stream_download(_spec(dataset, period, name), dest)
    finally:
        await transport.aclose()
