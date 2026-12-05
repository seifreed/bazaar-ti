"""Request contracts and payload helpers shared by API service adapters."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import quote

Encoding = Literal["json", "form", "multipart"]

UploadFile = tuple[str | None, bytes, str]
"""One multipart part: ``(filename or None, content, content type)``."""

JSON_CONTENT_TYPE = "application/json"
BINARY_CONTENT_TYPE = "application/octet-stream"


def json_part(data: dict[str, Any]) -> UploadFile:
    """Build a named multipart part carrying a JSON document, with no filename."""
    return (None, json.dumps(data).encode(), JSON_CONTENT_TYPE)


def file_part(filename: str, content: bytes) -> UploadFile:
    """Build a multipart part carrying an uploaded file."""
    return (filename, content, BINARY_CONTENT_TYPE)


def path_segment(value: str) -> str:
    """Percent-encode one URL path segment so values cannot alter its structure."""
    return quote(value, safe="")


@dataclass(frozen=True, slots=True)
class RequestSpec:
    """A single HTTP request description consumed by the shared transport."""

    method: Literal["GET", "POST"] = "POST"
    path: str = ""
    encoding: Encoding = "json"
    data: dict[str, Any] | None = None
    params: dict[str, str] | None = None
    files: dict[str, UploadFile] | None = None
    retryable: bool = True
    """False for writes where retrying a post-commit timeout could duplicate them."""
    operation: str | None = None
    """Stable endpoint label for logs; never contains request values."""


def request_kwargs(spec: RequestSpec) -> dict[str, Any]:
    """Translate a request description into keyword arguments for an HTTP client."""
    kwargs: dict[str, Any] = {}
    if spec.params is not None:
        kwargs["params"] = spec.params
    if spec.encoding == "json" and spec.data is not None:
        kwargs["json"] = spec.data
    elif spec.encoding == "form" and spec.data is not None:
        kwargs["data"] = spec.data
    elif spec.encoding == "multipart":
        kwargs["data"] = spec.data or {}
        kwargs["files"] = spec.files or {}
    return kwargs
