# RustScope performance

## Paired Linux benchmark

The baseline was the hybrid CLI/Web working tree at the start of the optimization. Both binaries were built in release mode on the same Linux x86_64 machine. Each run created a fresh state directory with 24 projects, 600 archived header reports per project, 20 imports of roughly 512 KB, and a loopback HTTP/1.1 mock. The mock uses TCP_NODELAY so delayed ACKs in the fixture do not dominate the zero-delay measurement. No real provider requests were made.

Latency values are median / p95 in milliseconds.

| Workload | Before | After |
|---|---:|---:|
| CLI startup with `--version` | 1.514 / 2.267 | 1.011 / 1.545 |
| Import a roughly 512 KB JSON report | 7.952 / 9.793 | 7.328 / 9.499 |
| Project history for 600 archived reports | 7.445 / 9.677 | 1.020 / 1.674 |
| Dashboard with 14,400 archived reports | 151.361 / 172.706 | 0.885 / 1.802 |
| SQLite part of archived-report counting | 49.976 / 59.054 | 0.252 / 0.274 |
| First-time analysis on the zero-delay mock | 1.505 / 4.568 | 1.217 / 2.557 |

The history API now returns the first 100 rows plus a next offset. The baseline returned the entire project history. The SQLite measurement likewise compares the old per-project payload queries used for counting against the new set-based count. These comparisons measure delivering the first page and the count, respectively.

| Other measurements | Before | After |
|---|---:|---:|
| Web server peak RSS | 29,716 KiB | 22,680 KiB |
| Embedded JavaScript transferred with gzip accepted | 19,577 bytes | 6,477 bytes |
| Eight simultaneous requests with a 150 ms mock | 1 completed, 7 rejected | 8 completed |
| Burst wall time | 156.425 ms | 463.636 ms |
| Burst success latency, median / p95 | 155.156 / 155.156 ms | 309.612 / 459.670 ms |

Burst wall time measures completion of the entire set of requests, including rejections. The baseline latency distribution has one successful sample. The optimized burst takes three waves under the three-request limit.

## What changed

- CLI help and version exit before Tokio starts. The web runtime uses two worker threads. Report decoding, encryption, and larger import processing run on Tokio's blocking pool.
- SQLite counts reports without pulling archived evidence into application memory. History queries project selected metadata only and use indexes for membership and per-project date order. Writes of validated guidance and its cache record share a transaction.
- A single HTTP client reuses idle connections. Provider requests omit absent optional findings fields, reuse the parsed catalog, and keep the report evidence local. The background path consumes streamed provider responses incrementally and validates the final result. A bounded retry respects the configured total timeout.
- The web application keeps a bounded in-memory queue and tracks browser-visible status and cancellation. Embedded static assets are compressed when the browser accepts gzip. Authenticated API responses remain uncompressed.
- Guidance is scoped to the account, project, report content, provider, model, and request settings. A successful result is reused for an equivalent request. Regeneration bypasses the cache and leaves the previous saved guidance in place until the replacement has validated.

### SQLite journal and pool decision

A separate local experiment used one SQLite connection, 14,400 seeded rows, and 120 samples per journal mode. Median / p95 for a small indexed count was 0.029 / 0.045 ms with the rollback journal and 0.023 / 0.026 ms with WAL. Median / p95 for a single-row commit was 0.036 / 0.186 ms and 0.012 / 0.023 ms respectively. This experiment measured a serial connection on the local filesystem. The application retains its single-connection pool, existing journal behavior, and process-level state lock. The lock already serializes CLI and web processes against the same state, and the measured read-path gain came from fetching less data.

## Reproduce

Save the original release binary before building the updated checkout. Run both against the same benchmark script.

```sh
cargo build --release --locked
python3 tests/benchmark.py /path/to/baseline/rustscope
python3 tests/benchmark.py target/release/rustscope
```

The benchmark reports startup, import, history, dashboard, SQL, and mock analysis latency. It reads Linux process peak RSS from `/proc`. Absolute times depend on the machine and filesystem. Provider latency, provider rate limits, large report bodies, and deep history offsets remain sources of latency. Jobs in progress stop with the server. The provider may still process or charge for a cancelled request already sent over the network.
