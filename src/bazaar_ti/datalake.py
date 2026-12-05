"""Public facade for the abuse.ch datalake client."""

from __future__ import annotations

from .services.datalake import (
    DAILY,
    DATASETS,
    HOURLY,
    MALWAREBAZAAR,
    PERIODS,
    URLHAUS,
    BatchOptions,
    download_batch,
    download_batch_async,
    download_batch_to_file,
    download_batch_to_file_async,
)

__all__ = [
    "DAILY",
    "DATASETS",
    "HOURLY",
    "MALWAREBAZAAR",
    "PERIODS",
    "URLHAUS",
    "BatchOptions",
    "download_batch",
    "download_batch_async",
    "download_batch_to_file",
    "download_batch_to_file_async",
]
