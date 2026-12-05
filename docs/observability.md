# Logging and observability

See [the audit and scorecard](observability-audit.md) for baseline evidence,
current scores, and open verification limits.

`bazaar-ti` is a Python client library and command-line tool. It does not host
HTTP requests, run a daemon, maintain a database, or operate a task scheduler.
Its observable work is outbound API traffic, retries, downloads, file writes,
bounded bulk lookups, and CLI failures.

## Architecture and destinations

The HTTP transport is the shared boundary for synchronous, asynchronous,
buffered, and streamed API operations. It emits standard-library `logging`
records through `bazaar_ti.transport`; it installs no handlers when imported.
Library applications own their logging configuration and can send records to
their existing console, file, system, or centralized logging handlers.

The CLI configures the `bazaar_ti` logger namespace on `stderr`. This keeps
machine-readable results on `stdout`. There is no required remote service,
logging dependency, file rotation policy, or background logging thread. The
host application owns retention and log collection.

```sh
bazaar-ti --log-level INFO --log-format json threatfox get_iocs --days 1
```

Supported CLI levels are `DEBUG`, `INFO`, `WARNING`, `ERROR`, and `CRITICAL`.
The default is `WARNING`; routine successful requests are emitted at `INFO`,
operation failures are emitted at `ERROR`, and rate limits at `WARNING`.
Text mode keeps its concise CLI error line without a duplicate event; JSON mode
emits one structured error event. `CRITICAL` is available for application-level
use; the client does not classify ordinary API failures as process-fatal.

Applications can configure the standard logger directly:

```python
import logging

logging.basicConfig(level=logging.INFO)
```

## Event conventions

Successful operations produce one `INFO` event named `http.operation`.
Operation failures produce an `ERROR` event; rate limits use `WARNING`.
Events include `outcome: error` and an `error_type`; asynchronous cancellation
has `outcome: cancelled`. Every event
includes `operation`, `http_method`, and `duration_ms`. Operations identify
the API query or fixed URLhaus/datalake endpoint, as well as whether the call
returned JSON, text, or a buffered/streamed download. Request values are never
used as operation labels. JSON output also contains a UTC ISO-8601 `timestamp`, `level`,
`message`, and `logger` (the component name). Only allow-listed contextual
fields are serialized. Text output includes those same allow-listed fields and
escapes carriage returns and newlines in messages.

At `DEBUG`, each bounded retry also emits `http.retry` with its attempt number
and backoff delay (`retry_delay_ms`). This does not include the URL or request
data. Successful HTTP operations include `http_status`; typed HTTP failures
include `http_status` and a stable `error_code` such as `auth_rejected` or
`rate_limited`. Connection failures use `request_failed` without an HTTP status.
Download events include the number of bytes written, never the path or contents.
CLI exception messages use stable local descriptions and do not copy arbitrary
error text from remote response bodies.

Each CLI bulk lookup emits one aggregate `bulk.complete` event with item,
success, failure, and skipped counts. Its outcome is `success`, `partial`, or
`rate_limited`; no input values are included. Clean batches use `INFO`; partial
and rate-limited batches use `WARNING`.

Example:

```json
{"timestamp":"2026-12-05T12:00:00+00:00","level":"INFO","message":"HTTP operation completed","logger":"bazaar_ti.transport","event_name":"http.operation","operation":"http.json","http_method":"POST","http_status":200,"duration_ms":42.7,"outcome":"success"}
```

No request ID, correlation ID, trace ID, or span ID is generated. A standalone
outbound client has no incoming context to propagate; callers can add context
using their own logging filters/adapters if their application has one. The
client does not ship metrics or OpenTelemetry because it has no service health
endpoint or distributed execution path to instrument.

## Privacy and security

Events intentionally exclude full URLs and paths, query/form/JSON parameters,
Auth-Key headers, upload names and contents, response bodies, and exception
messages. The JSON formatter serializes a fixed field allowlist, escaping
control characters in the encoded record. Errors still propagate as the
existing typed exceptions; logs add only the exception class and operation
timing. Do not add IOC values or secrets to event messages or fields.

## How to diagnose

- Use `--log-level INFO` to see successful API operation type, method, outcome,
  and latency.
- Use `--log-level DEBUG` to see retries and routine diagnostic details.
- Keep CLI result output on `stdout` and collect diagnostic output from
  `stderr`.
- Configure retention, access controls, and redaction for any external handler
  in the host application; `bazaar-ti` does not write local log files.

When adding an operation, keep instrumentation at the shared transport or
workflow boundary, use a fixed `event_name` and low-cardinality `operation`,
and never include caller-provided values. Prefer one completion event over
separate start and finish events unless the operation can remain active long
enough that an in-progress event is operationally useful.
