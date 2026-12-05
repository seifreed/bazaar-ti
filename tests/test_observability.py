"""Tests for safe, structured application logs."""

from __future__ import annotations

import asyncio
import json
import logging
from concurrent.futures import ThreadPoolExecutor
from http import HTTPStatus
from pathlib import Path
from typing import Any, cast

import pytest

from bazaar_ti.core.context import correlation_id
from bazaar_ti.core.errors import AuthError, RateLimitError, TransportError
from bazaar_ti.core.requests import RequestSpec
from bazaar_ti.core.transport import Transport
from bazaar_ti.observability import JsonFormatter, configure_logging
from bazaar_ti.services.request_specs import json_query
from tests.conftest import ReplyApp

_CONCURRENT_REQUESTS = 4
_FIRST_RETRY_DELAY_MS = 500
_UNROUTABLE = "http://127.0.0.1:1/"


def test_json_formatter_emits_utc_service_environment_and_allowlisted_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BAZAAR_TI_ENVIRONMENT", "staging")
    record = logging.LogRecord("bazaar_ti.transport", logging.INFO, "", 0, "done\n", (), None)
    record.event_name = "http.operation"
    record.duration_ms = 1.25
    record.error_code = "auth_rejected"
    record.http_status = HTTPStatus.UNAUTHORIZED
    record.__dict__["unlisted_value"] = "must-not-appear"
    rendered = JsonFormatter().format(record)
    payload = json.loads(rendered)
    assert payload["timestamp"].endswith("+00:00")
    assert payload["event_name"] == "http.operation"
    assert payload["error_code"] == "auth_rejected"
    assert payload["http_status"] == HTTPStatus.UNAUTHORIZED
    assert payload["service"] == "bazaar-ti"
    assert payload["environment"] == "staging"
    assert payload["message"] == "done\n"
    assert "unlisted_value" not in payload
    assert "\n" not in rendered


def test_query_spec_has_a_stable_operation_label_without_request_values() -> None:
    spec = json_query("search_ioc", search_term="sensitive-ioc")
    assert spec.operation == "search_ioc"
    assert spec.data == {"query": "search_ioc", "search_term": "sensitive-ioc"}


def test_http_success_event_omits_request_data_and_auth_key(
    base_url: str, app: ReplyApp, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="bazaar_ti.transport")
    transport = Transport(base_url, "secret-auth-key")
    try:
        assert transport.request_json_sync(
            RequestSpec(
                path="sensitive-ioc",
                data={"token": "sensitive-value"},
                operation="search_ioc",
            )
        ) == {"query_status": "ok"}
    finally:
        transport.close()
    record = next(record for record in caplog.records if record.name == "bazaar_ti.transport")
    event = cast(Any, record)
    assert event.operation == "search_ioc"
    assert event.outcome == "success"
    assert not hasattr(event, "correlation_id")
    assert event.duration_ms >= 0
    assert event.http_status == HTTPStatus.OK
    assert "sensitive-ioc" not in record.getMessage()
    assert "sensitive-value" not in record.getMessage()
    assert "secret-auth-key" not in record.getMessage()


async def test_async_http_success_emits_the_same_event_shape(
    base_url: str, app: ReplyApp, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="bazaar_ti.transport")
    transport = Transport(base_url, "")
    try:
        assert await transport.request_json(RequestSpec(operation="get_iocs")) == {
            "query_status": "ok"
        }
    finally:
        await transport.aclose()
    record = next(record for record in caplog.records if record.name == "bazaar_ti.transport")
    event = cast(Any, record)
    assert event.operation == "get_iocs"
    assert event.outcome == "success"
    assert event.http_status == HTTPStatus.OK


def test_http_error_event_keeps_error_type_without_exception_text(
    base_url: str, app: ReplyApp, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="bazaar_ti.transport")
    app.reply = (401, b'{"error":"rejected"}')
    transport = Transport(base_url, "secret-auth-key")
    try:
        with pytest.raises(AuthError):
            transport.request_json_sync(RequestSpec(path="sensitive-ioc"))
    finally:
        transport.close()
    record = next(record for record in caplog.records if record.name == "bazaar_ti.transport")
    event = cast(Any, record)
    assert event.error_type == "AuthError"
    assert event.error_code == "auth_rejected"
    assert event.http_status == HTTPStatus.UNAUTHORIZED
    assert event.outcome == "error"
    assert "secret-auth-key" not in record.getMessage()
    assert "sensitive-ioc" not in record.getMessage()


def test_rate_limit_event_uses_warning_level(
    base_url: str, app: ReplyApp, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="bazaar_ti.transport")
    app.reply = (HTTPStatus.TOO_MANY_REQUESTS, b'{"query_status":"rate_limited"}')
    transport = Transport(base_url, "")
    try:
        with pytest.raises(RateLimitError):
            transport.request_json_sync(RequestSpec(operation="get_iocs"))
    finally:
        transport.close()
    record = next(record for record in caplog.records if record.name == "bazaar_ti.transport")
    event = cast(Any, record)
    assert record.levelno == logging.WARNING
    assert event.error_code == "rate_limited"
    assert event.http_status == HTTPStatus.TOO_MANY_REQUESTS


def test_invalid_response_event_has_safe_code_and_status(
    base_url: str, app: ReplyApp, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="bazaar_ti.transport")
    app.reply = (HTTPStatus.OK, b"not json")
    transport = Transport(base_url, "")
    try:
        with pytest.raises(TransportError):
            transport.request_json_sync(RequestSpec(operation="search_ioc"))
    finally:
        transport.close()
    record = next(record for record in caplog.records if record.name == "bazaar_ti.transport")
    event = cast(Any, record)
    assert event.error_code == "invalid_json"
    assert event.http_status == HTTPStatus.OK
    assert "not json" not in record.getMessage()


def test_stream_download_event_reports_size_without_path_or_content(
    base_url: str,
    app: ReplyApp,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="bazaar_ti.transport")
    app.reply = (HTTPStatus.OK, b"MZ-sample-content")
    target = tmp_path / "sensitive-sample.exe"
    transport = Transport(base_url, "")
    try:
        assert transport.stream_download_sync(
            RequestSpec(method="GET", operation="sample.download"), target
        ) == len(b"MZ-sample-content")
    finally:
        transport.close()
    record = next(record for record in caplog.records if record.name == "bazaar_ti.transport")
    event = cast(Any, record)
    assert event.download_bytes == len(b"MZ-sample-content")
    assert str(target) not in record.getMessage()
    assert "MZ-sample-content" not in record.getMessage()


def test_buffered_download_event_reports_size(
    base_url: str, app: ReplyApp, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="bazaar_ti.transport")
    data = b"MZ-buffered-sample"
    app.reply = (HTTPStatus.OK, data)
    transport = Transport(base_url, "")
    try:
        assert transport.request_download_sync(RequestSpec(operation="sample.download")) == data
    finally:
        transport.close()
    record = next(record for record in caplog.records if record.name == "bazaar_ti.transport")
    assert cast(Any, record).download_bytes == len(data)


def test_cancelled_operation_is_observable(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="bazaar_ti.transport")
    transport = Transport("https://example.invalid/", "")
    with pytest.raises(asyncio.CancelledError), transport._logged("http.json", RequestSpec()):
        raise asyncio.CancelledError
    record = next(record for record in caplog.records if record.name == "bazaar_ti.transport")
    assert cast(Any, record).outcome == "cancelled"


def test_cancelled_operation_is_quiet_when_info_is_disabled(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING, logger="bazaar_ti.transport")
    transport = Transport("https://example.invalid/", "")
    with pytest.raises(asyncio.CancelledError), transport._logged("http.json", RequestSpec()):
        raise asyncio.CancelledError
    assert not [record for record in caplog.records if record.name == "bazaar_ti.transport"]


def test_concurrent_requests_emit_separate_events(
    base_url: str, app: ReplyApp, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="bazaar_ti.transport")
    transport = Transport(base_url, "")
    try:
        with ThreadPoolExecutor(max_workers=_CONCURRENT_REQUESTS) as pool:
            results = list(
                pool.map(
                    lambda _: transport.request_json_sync(RequestSpec()),
                    range(_CONCURRENT_REQUESTS),
                )
            )
    finally:
        transport.close()
    assert results == [{"query_status": "ok"}] * _CONCURRENT_REQUESTS
    events = [record for record in caplog.records if record.name == "bazaar_ti.transport"]
    assert len(events) == _CONCURRENT_REQUESTS
    assert all(cast(Any, record).http_status == HTTPStatus.OK for record in events)


def test_configure_logging_emits_json_to_stderr(capsys: pytest.CaptureFixture[str]) -> None:
    logger = logging.getLogger("bazaar_ti")
    handlers, level, propagate = logger.handlers[:], logger.level, logger.propagate
    try:
        configure_logging("INFO", "json")
        logging.getLogger("bazaar_ti.test").info("ready")
        output = capsys.readouterr().err
        payload = json.loads(output)
        assert payload["message"] == "ready"
        assert payload["level"] == "INFO"
    finally:
        logger.handlers.clear()
        logger.handlers.extend(handlers)
        logger.setLevel(level)
        logger.propagate = propagate


def test_text_logs_include_safe_context_and_escape_newlines(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BAZAAR_TI_ENVIRONMENT", "staging")
    logger = logging.getLogger("bazaar_ti")
    handlers, level, propagate = logger.handlers[:], logger.level, logger.propagate
    try:
        configure_logging("INFO", "text")
        logging.getLogger("bazaar_ti.test").info(
            "finished\nrequest", extra={"operation": "search_ioc", "outcome": "success"}
        )
        output = capsys.readouterr().err
        assert "finished\\nrequest" in output
        assert "service='bazaar-ti'" in output
        assert "environment='staging'" in output
        assert "operation='search_ioc'" in output
        assert "outcome='success'" in output
        assert output.count("\n") == 1
    finally:
        logger.handlers.clear()
        logger.handlers.extend(handlers)
        logger.setLevel(level)
        logger.propagate = propagate


def test_retry_event_reports_backoff_without_request_values(
    base_url: str, app: ReplyApp, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="bazaar_ti.transport")
    app.fail_on = b"sensitive-ioc"
    app.fail_reply = (500, b'{"error":"unavailable"}')
    transport = Transport(base_url, "", retries=1)
    token = correlation_id.set("bulk-test-id")
    try:
        with pytest.raises(TransportError):
            transport.request_json_sync(RequestSpec(data={"query": "sensitive-ioc"}))
    finally:
        transport.close()
        correlation_id.reset(token)
    event = cast(
        Any,
        next(record for record in caplog.records if cast(Any, record).event_name == "http.retry"),
    )
    assert event.retry == 1
    assert event.retry_delay_ms == _FIRST_RETRY_DELAY_MS
    assert event.correlation_id == "bulk-test-id"
    assert "sensitive-ioc" not in event.getMessage()


def test_network_failure_event_has_code_without_exception_details(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger="bazaar_ti.transport")
    transport = Transport(_UNROUTABLE, "", retries=0, timeout=0.1)
    try:
        with pytest.raises(TransportError):
            transport.request_json_sync(RequestSpec(operation="search_ioc"))
    finally:
        transport.close()
    record = next(record for record in caplog.records if record.name == "bazaar_ti.transport")
    event = cast(Any, record)
    assert event.error_code == "request_failed"
    assert event.error_type == "TransportError"
    assert event.outcome == "error"
    assert "127.0.0.1" not in record.getMessage()
