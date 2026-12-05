"""Exception hierarchy shared by every abuse.ch service client."""

from __future__ import annotations


class BazaarTIError(Exception):
    """Base class for every error raised by this library."""

    def __init__(
        self,
        *args: object,
        error_code: str | None = None,
        http_status: int | None = None,
    ) -> None:
        super().__init__(*args)
        self.error_code = error_code
        self.http_status = http_status


class AuthError(BazaarTIError):
    """The Auth-Key is missing, invalid, or rejected by the server."""


class RateLimitError(BazaarTIError):
    """The server answered with HTTP 429 (too many requests)."""


class TransportError(BazaarTIError):
    """A network failure, timeout, unexpected HTTP status, or malformed body."""
