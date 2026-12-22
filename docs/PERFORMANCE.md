# RustScope performance

## RustScope 2.0 URL workflow

Run a paired benchmark on Linux with release binaries built from the baseline and candidate. Build the baseline at `5aba9b6` in a separate checkout and record its binary path before building the candidate. From the candidate checkout, run the release profile.

```sh
cargo build --release --locked
python3 tests/workbench_benchmark.py --profile release --baseline /path/to/baseline/rustscope
```

Both binaries use the same HTTPS loopback fixture and separate disposable state. After three warmups, the script times 30 URL checks with fresh state for each check and 30 searches over a ledger with 50 saved bundle runs. It verifies that each timed check sends one GET and that loading saved reports in the workbench sends no additional GETs. Workbench cold-start time ends when it announces its session URL. The script samples server RSS after 30 seconds idle. No browser or model runs during the benchmark.

The JSON includes median and p95 result and history latency, server cold-start time, idle RSS in bytes, sample count, and machine details. The targets are a first-result p95 below 2 seconds and idle RSS below 50 MiB. Interpret these numbers as local fixture measurements. To time the existing offline benchmark with a debug binary, run `python3 tests/workbench_benchmark.py`.

The paired run used Ubuntu on WSL2 with Linux 6.6.87, glibc 2.39, and an AMD Ryzen 5 4600H with 12 logical CPUs. The candidate met both targets.

| Workload | Baseline `5aba9b6` | RustScope 2.0 candidate |
|---|---:|---:|
| First result, median / p95 | 69.637 / 112.898 ms | 53.275 / 74.541 ms |
| History search, median / p95 | 21.439 / 30.560 ms | 14.789 / 15.980 ms |
| Workbench cold start | 31.346 ms | 25.044 ms |
| Idle workbench RSS | 14.29 MiB | 14.86 MiB |

## Paired Linux benchmark

These release measurements predate the embedded shadcn workbench. They do not measure its asset size or startup performance.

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
