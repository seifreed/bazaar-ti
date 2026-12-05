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
| Architecture and decoupling | 10 | Standard-library logger namespace; transport boundary instrumentation; context lives in the core context module; no runtime logging dependency |
| Functional coverage | 10 | Sync/async JSON, text, download, stream, retry, cancellation, bulk summaries, and all CLI error boundaries |
| Event quality | 10 | Stable operation labels, outcome, duration, HTTP status, retry delay, error code, byte counts, and batch counts |
| Structured consistency | 10 | UTC JSON, service/environment labels, component logger, and one allowlist shared by text/JSON output |
| Context and correlation | 10 | Bulk summary, sync worker requests, and retries share a per-run ID using thread-safe context-local storage; isolated requests do not invent IDs |
| Security and privacy | 10 | Structured events omit exception text; remote response details are excluded from CLI errors; text errors escape controls; request values and JSON/text injection are covered by tests |
| Performance and resilience | 10 | No background thread or required destination; disabled events skip timer and record creation; bounded retries and concurrent paths tested |
| Configuration and portability | 10 | CLI level/format controls, optional environment label, stderr destination, and replaceable standard-library handlers |
| Error handling | 10 | Operation errors are ERROR and rate limits WARNING; CLI boundaries report expected and unexpected failures once without remote response details or duplicate bulk errors |
| Testing and verification | 9 | 490 offline tests pass with 100% line and branch coverage; five of six live integrations pass, while MalwareBazaar's sample download returns HTTP 429; static checks, dependency audit, and package build pass |

The current mean is **9.9/10** across the ten applicable dimensions.

## Remaining external validation limit

- Five live integrations passed. MalwareBazaar metadata lookup passed, but its
  sample download returned HTTP 429 on five attempts, including after the IP
  change and the latest retry; its metadata query passes. A separate live
  URLhaus check passed. Local-server tests cover
  download status, error events, and safe diagnostics. The [official
  FAQ](https://bazaar.abuse.ch/faq/#api-limit) documents a daily limit of 2,000
  file downloads per source IP. This live environment remains rate-limited, so
  the production integration check is not considered passed.
- `pip-audit` found no known vulnerabilities in auditable installed
  dependencies; it skipped this editable local distribution. Bandit scanned
  the source tree separately.
- Distributed traces, metrics, and health endpoints remain out of scope because
  this package has no inbound server or distributed runtime; correlation IDs
  link only the concurrent bulk requests the CLI actually groups.

Do not mark the objective complete while the MalwareBazaar live download check
still returns HTTP 429.
