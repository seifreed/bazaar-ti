"""Bounded-memory persistence for streamed downloads."""

from __future__ import annotations

import os
import tempfile
from collections.abc import AsyncIterator, Iterator
from contextlib import suppress
from pathlib import Path
from typing import BinaryIO

from .errors import TransportError
from .response import ensure_download

_STREAM_CHUNK = 1 << 20
"""Maximum streamed chunk retained in memory (1 MiB)."""

_MAX_ERROR_BODY = 1 << 20
"""Maximum JSON error response buffered while distinguishing it from a file."""


class _Spool:
    """Atomically replaces ``dest`` with a complete streamed download."""

    def __init__(self, dest: Path) -> None:
        self._dest = dest
        self._handle: BinaryIO | None = None
        self._temp: Path | None = None
        self._prefix = bytearray()
        self._error: list[bytes] | None = None
        self._error_size = 0
        self._written = 0

    def _open(self) -> None:
        descriptor, name = tempfile.mkstemp(
            prefix=f".{self._dest.name}.", suffix=".part", dir=self._dest.parent
        )
        self._temp = Path(name)
        try:
            self._handle = os.fdopen(descriptor, "wb")
        except BaseException:
            with suppress(OSError):
                os.close(descriptor)
            self._temp.unlink(missing_ok=True)
            self._temp = None
            raise

    def _write(self, chunk: bytes) -> None:
        if self._handle is None:
            self._open()
        handle = self._handle
        if handle is None:
            raise OSError("Temporary download file is not open.")
        handle.write(chunk)
        self._written += len(chunk)

    def add(self, chunk: bytes) -> None:
        if self._error is not None:
            if self._error_size + len(chunk) > _MAX_ERROR_BODY:
                raise TransportError(
                    "Download error response exceeded 1 MiB.",
                    error_code="download_error_too_large",
                )
            self._error.append(chunk)
            self._error_size += len(chunk)
            return
        if self._handle is None:
            self._prefix.extend(chunk)
            candidate = self._prefix.lstrip()
            if candidate[:1] == b"{":
                if len(self._prefix) > _MAX_ERROR_BODY:
                    raise TransportError(
                        "Download error response exceeded 1 MiB.",
                        error_code="download_error_too_large",
                    )
                self._error = [bytes(self._prefix)]
                self._error_size = len(self._prefix)
                self._prefix.clear()
                return
            if candidate or len(self._prefix) > _MAX_ERROR_BODY:
                self._write(bytes(self._prefix))
                self._prefix.clear()
                return
            return
        self._write(chunk)

    def finish(self) -> int:
        if self._error is not None:
            body = ensure_download(b"".join(self._error))
            self._write(body)
        elif self._handle is None and self._prefix:
            self._write(bytes(self._prefix))
            self._prefix.clear()
        if self._handle is None or not self._written:
            raise TransportError("Download was empty; the server sent no content.")
        self._handle.close()
        self._handle = None
        temp = self._temp
        if temp is None:
            raise OSError("Temporary download file is missing.")
        os.replace(temp, self._dest)
        self._temp = None
        return self._written

    def abort(self) -> None:
        """Remove the temporary download, leaving any existing destination alone."""
        try:
            if self._handle is not None:
                self._handle.close()
        finally:
            self._handle = None
            if self._temp is not None:
                self._temp.unlink(missing_ok=True)
                self._temp = None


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
