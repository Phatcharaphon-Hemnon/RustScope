# RustScope performance

## Paired Linux benchmark

The baseline was the hybrid CLI and web working tree before optimization. Both release binaries ran on the same Linux x86_64 machine. Each run used fresh state with 24 projects, 600 archived header reports per project, and 20 imports of roughly 512 KB. All provider requests went to a loopback HTTP/1.1 mock with `TCP_NODELAY` enabled to keep delayed ACKs from dominating the zero-delay measurement.

Latency values are median / p95 in milliseconds.

| Workload | Before | After |
|---|---:|---:|
| CLI startup with `--version` | 1.514 / 2.267 | 1.011 / 1.545 |
| Import a roughly 512 KB JSON report | 7.952 / 9.793 | 7.328 / 9.499 |
| Project history for 600 archived reports | 7.445 / 9.677 | 1.020 / 1.674 |
| Dashboard with 14,400 archived reports | 151.361 / 172.706 | 0.885 / 1.802 |
| SQLite part of archived-report counting | 49.976 / 59.054 | 0.252 / 0.274 |
| First-time analysis on the zero-delay mock | 1.505 / 4.568 | 1.217 / 2.557 |

The history measurement compares the baseline's full project history with the optimized API's first 100 rows and next offset. The SQLite measurement compares the baseline's per-project payload queries with a single set-based count.

| Other measurements | Before | After |
|---|---:|---:|
| Web server peak RSS | 29,716 KiB | 22,680 KiB |
| Embedded JavaScript transferred with gzip accepted | 19,577 bytes | 6,477 bytes |
| Eight simultaneous requests with a 150 ms mock | 1 completed, 7 rejected | 8 completed |
| Burst wall time | 156.425 ms | 463.636 ms |
| Burst success latency, median / p95 | 155.156 / 155.156 ms | 309.612 / 459.670 ms |

Burst wall time includes all eight requests, including rejections. The baseline has one successful latency sample. The optimized server completed the burst in three batches under its three-request concurrency limit.

## Changes measured by the benchmark

- CLI help and version exit before Tokio starts. The web runtime uses two worker threads. Report decoding, encryption, and larger import processing run on Tokio's blocking pool.
- SQLite counts reports without loading archived evidence into application memory. History queries fetch only the metadata they display and use indexes for membership and date order within each project. One transaction writes validated guidance and its cache record.
- A single HTTP client reuses idle connections. RustScope reuses the parsed catalog, omits absent optional fields from provider requests, and keeps report evidence local. Background jobs read provider streams incrementally and validate the finished result. Retries stay within the configured total timeout.
- The server keeps a bounded queue in memory. The browser can check job status and request cancellation. The server compresses embedded static assets when the browser accepts gzip. Authenticated API responses remain uncompressed.
- Guidance is scoped to the account, project, report content, provider, model, and request settings. A successful result is reused for an equivalent request. Regeneration bypasses the cache and leaves the previous saved guidance in place until the replacement has validated.

### SQLite journal and pool decision

A separate experiment used one SQLite connection on the local filesystem, 14,400 seeded rows, and 120 samples per journal mode. Median / p95 for a small indexed count was 0.029 / 0.045 ms with the rollback journal and 0.023 / 0.026 ms with WAL. For a single-row commit, the figures were 0.036 / 0.186 ms with the rollback journal and 0.012 / 0.023 ms with WAL. The paired benchmark's read gains came from fetching less data. The benchmarked implementation kept the project database's single-connection pool, journal behavior, and process-level state lock.

The current project database still uses a single-connection pool and takes the state lock only while opening storage. The separate local workbench ledger uses WAL. [Storage architecture](ARCHITECTURE.md)

## Reproduce

Save the baseline release binary before building a comparison checkout. For the historical pair, use the benchmark script from commit `51740df` with both binaries. That version reads the original web server startup output. The current script reads the unified workbench's session URL.

```sh
cargo build --release --locked
python3 tests/benchmark.py target/release/rustscope
```

The benchmark records startup, import, history, dashboard, SQL, and mock analysis latency. It reads peak RSS from Linux `/proc`. Compare results on the same machine and filesystem. Provider latency and rate limits, large reports, and deep history offsets affect real workloads. Stopping the server stops local jobs in progress. A provider may still process or charge for a request it already received.
