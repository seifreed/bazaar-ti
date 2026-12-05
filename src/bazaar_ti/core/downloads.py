"""Bounded-memory persistence for streamed downloads."""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import BinaryIO

from .errors import TransportError
from .response import ensure_download

_STREAM_CHUNK = 1 << 20
"""Maximum streamed chunk retained in memory (1 MiB)."""


class _Spool:
    """Writes streamed chunks to ``dest`` and removes partial files on failure."""

    def __init__(self, dest: Path) -> None:
        self._dest = dest
        self._handle: BinaryIO | None = None
        self._error: list[bytes] | None = None
        self._written = 0

    def add(self, chunk: bytes) -> None:
        if self._error is not None:
            self._error.append(chunk)
            return
        if self._handle is None:
            if chunk.lstrip()[:1] == b"{":
                self._error = [chunk]
                return
            self._handle = self._dest.open("wb")
        self._handle.write(chunk)
        self._written += len(chunk)

    def finish(self) -> int:
        if self._error is not None:
            body = ensure_download(b"".join(self._error))
            self._dest.write_bytes(body)
            return len(body)
        if self._handle is None or not self._written:
            raise TransportError("Download was empty; the server sent no content.")
        self._handle.close()
        return self._written

    def abort(self) -> None:
        """Drop a partial file, leaving an untouched ``dest`` alone."""
        if self._handle is None:
            return
        self._handle.close()
        self._dest.unlink(missing_ok=True)


def spool_to_file(chunks: Iterator[bytes], dest: Path) -> int:
    """Write streamed chunks to ``dest``, returning the byte count."""
    spool = _Spool(dest)
    try:
        for chunk in chunks:
            spool.add(chunk)
        return spool.finish()
    except BaseException:
        spool.abort()
        raise


async def spool_to_file_async(chunks: AsyncIterator[bytes], dest: Path) -> int:
    """Async twin; disk writes stay synchronous between network chunks."""
    spool = _Spool(dest)
    try:
        async for chunk in chunks:
            spool.add(chunk)
        return spool.finish()
    except BaseException:
        spool.abort()
        raise
