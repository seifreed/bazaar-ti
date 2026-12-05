"""Shared policies for constructing abuse.ch API request descriptions."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import fields
from typing import TYPE_CHECKING, Any

from ..core.errors import BazaarTIError
from ..core.requests import Encoding, RequestSpec, file_part, json_part

if TYPE_CHECKING:
    from _typeshed import DataclassInstance


def drop_unset(fields_: Mapping[str, Any]) -> dict[str, Any]:
    """Omit absent fields while preserving explicit zero and false values."""
    return {key: value for key, value in fields_.items() if value is not None}


def result_count(name: str, value: int | None) -> int | None:
    """Reject non-positive counts that individual abuse.ch APIs interpret inconsistently."""
    if value is not None and value < 1:
        raise BazaarTIError(f"{name} must be 1 or more (got {value}).")
    return value


def query_spec(
    query: str, encoding: Encoding, *, retryable: bool = True, **fields_: Any
) -> RequestSpec:
    """Build a query-selected request using the chosen body encoding."""
    return RequestSpec(
        encoding=encoding,
        data={"query": query} | drop_unset(fields_),
        retryable=retryable,
        operation=query,
    )


def json_query(query: str, *, retryable: bool = True, **fields_: Any) -> RequestSpec:
    """Build a query whose arguments travel as JSON."""
    return query_spec(query, "json", retryable=retryable, **fields_)


def form_query(query: str, *, retryable: bool = True, **fields_: Any) -> RequestSpec:
    """Build a query whose arguments travel as form fields."""
    return query_spec(query, "form", retryable=retryable, **fields_)


def set_options(options: DataclassInstance) -> dict[str, Any]:
    """Return the explicitly set dataclass option values in declaration order."""
    return drop_unset({field.name: getattr(options, field.name) for field in fields(options)})


def upload_spec(options: DataclassInstance, filename: str, content: bytes) -> RequestSpec:
    """Build a non-retryable multipart request with JSON metadata and one file."""
    return RequestSpec(
        encoding="multipart",
        files={
            "json_data": json_part(set_options(options)),
            "file": file_part(filename, content),
        },
        retryable=False,
        operation="file.upload_or_scan",
    )
