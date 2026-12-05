"""Lifecycle base classes for synchronous and asynchronous API clients."""

from __future__ import annotations

from pathlib import Path
from types import TracebackType
from typing import ClassVar, Self

from ..core.config import DEFAULT_RETRIES, DEFAULT_TIMEOUT, resolve_auth_key
from ..core.transport import Transport


class _ServiceBase:
    """Resolves the Auth-Key and owns the :class:`Transport` for one service."""

    base_url: ClassVar[str]

    def __init__(
        self,
        auth_key: str | None = None,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        retries: int = DEFAULT_RETRIES,
        config_path: Path | None = None,
        base_url: str | None = None,
    ) -> None:
        key = resolve_auth_key(auth_key, config_path)
        self._key = key
        self._t = Transport(base_url or self.base_url, key, timeout=timeout, retries=retries)
        self._open_extra_transports(base_url, timeout=timeout, retries=retries)

    def _open_extra_transports(self, base_url: str | None, *, timeout: float, retries: int) -> None:
        """Open any transport a service needs beside the one for its base URL.

        Only URLhaus does — its submissions go to a different host than its
        queries. A hook rather than a second ``__init__`` there because the
        only way to override one and forward it unchanged is to restate all six
        parameters, and that copy is held by nothing: one added here and not
        there would be accepted by the Urlhaus constructor and dropped without
        a word. Forwarding with ``*args`` instead is not available — the
        clients ship ``py.typed``, and a var-args signature turns off argument
        checking for every caller, which is what ``test_clients_expose_a_
        checkable_signature`` exists to prevent.
        """


class AsyncService(_ServiceBase):
    """Async client base with async context-manager support."""

    async def aclose(self) -> None:
        await self._t.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()


class SyncService(_ServiceBase):
    """Sync client base with context-manager support."""

    def close(self) -> None:
        self._t.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
