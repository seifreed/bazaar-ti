"""Datalake batch-download CLI subcommand."""

from __future__ import annotations

import argparse
from pathlib import Path

from ..core.config import DATALAKE_URL
from ..services.datalake import (
    DATASETS,
    PERIODS,
    BatchOptions,
    download_batch,
    download_batch_to_file,
)
from .output import emit


def _download(args: argparse.Namespace) -> None:
    options = BatchOptions(
        timeout=args.timeout,
        retries=args.retries,
        base_url=args.base_url or DATALAKE_URL,
    )
    if args.output is not None:
        written = download_batch_to_file(
            args.dataset, args.period, args.name, Path(args.output), options
        )
        print(f"Wrote {written} bytes to {args.output}")
    else:
        emit(download_batch(args.dataset, args.period, args.name, options), args)


def register(root: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = root.add_parser("datalake", help="Download hourly/daily batch archives")
    parser.add_argument("dataset", choices=DATASETS)
    parser.add_argument("period", choices=PERIODS)
    parser.add_argument("name", help="Archive name, e.g. 2026-07-24.zip")
    parser.add_argument("--output", "-o", default=None, help="Write the archive to this file.")
    parser.set_defaults(_plain_handler=_download)
