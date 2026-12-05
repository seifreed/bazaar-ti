# Observability audit

This is the evidence-backed scorecard for the logging and observability work.
It remains an interim audit until the open checks below are resolved.

## Baseline

The initial source scan found no logging configuration or logger calls in
`src/`. `Transport` issued buffered and streamed sync/async HTTP requests,
retried failures, and mapped statuses to typed exceptions without operational
events. `threaded_map` bounded worker concurrency, but CLI bulk runs had no
aggregate event. CLI `print` calls were user-facing result, file-write, and
error output, not a logging system. Existing security defenses included
Auth-Key redaction in transport error messages and typed errors.

| Dimension | Initial score | Evidence at baseline |
|---|---:|---|
| Architecture and decoupling | 2 | No shared logging layer or handler configuration |
| Functional coverage | 1 | No events around HTTP, retry, stream, or batch operations |
| Event quality | 1 | No operation result or duration events |
| Structured consistency | 1 | CLI text output only; no event schema |
| Context and correlation | N/A | Initial scope had no inbound requests or grouped batch execution |
| Security and privacy | 5 | Existing Auth-Key redaction, but no logging-specific privacy contract or tests |
| Performance and resilience | 2 | Bounded request concurrency existed; logging resilience was unimplemented |
| Configuration and portability | 1 | No log levels, format, or destination configuration |
| Error handling | 3 | Typed exceptions and CLI presentation existed, but no error events |
| Testing and verification | 0 | No logging behavior or privacy tests |

Correlation is excluded from both averages because this standalone outbound
client has no incoming context, queue, or service-to-service execution path.
The baseline mean across the other nine dimensions was **1.8/10**.

## Current assessment

| Dimension | Current score | Evidence |
|---|---:|---|
| Architecture and decoupling | 9 | Standard-library logger namespace; shared transport instrumentation; no runtime logging dependency |
| Functional coverage | 9 | Sync/async JSON, text, download, stream, retry, cancellation, and CLI bulk summary events |
| Event quality | 9 | Stable operation labels, outcome, duration, HTTP status, retry delay, error code, and batch counts |
| Structured consistency | 9.5 | UTC JSON and contextual text formatters with one allowlist |
| Context and correlation | 10 | Bulk summary, sync worker requests, and retries share a per-run ID using thread-safe context-local storage; isolated requests do not invent IDs |
| Security and privacy | 10 | No request values, arbitrary response-body details, or exception text in events/CLI errors; JSON/text injection and omission covered by tests |
| Performance and resilience | 9.5 | No background thread or required destination; disabled events skip timing/record construction; sync/async and concurrent paths tested |
| Configuration and portability | 9 | CLI level/format controls; Python logging handlers remain replaceable by library users |
| Error handling | 10 | Operation errors are ERROR and rate limits WARNING; CLI boundaries report expected and unexpected failures once without remote response details or duplicate bulk errors |
| Testing and verification | 9 | Offline suite has 100% line and branch coverage; five of six live integrations pass, but MalwareBazaar's download leg returned HTTP 429; static checks, dependency audit, and package build pass |

The current mean is **9.4/10** across the ten applicable dimensions.

## Open evidence and limits

- Text CLI failures remain human-readable; JSON CLI failures contain only
  stable error codes, types, and status, not exception messages. This is an
  intentional privacy tradeoff for structured output.
- Five live integrations passed. MalwareBazaar metadata lookup passed, but its
  sample download returned HTTP 429; local-server tests cover download status,
  error events, and safe diagnostics. Re-run that one integration after the
  remote quota window clears.
- `pip-audit` found no known vulnerabilities in auditable installed
  dependencies; it could not audit the local `bazaar-ti` project because this
  checkout version is not available on PyPI.
- Distributed traces, metrics, and health endpoints remain out of scope because
  this package has no inbound server or distributed runtime; correlation IDs
  link only the concurrent bulk requests the CLI actually groups.

These are not marked complete. Recalculate this table only after resolving or
explicitly accepting each open item with evidence.
