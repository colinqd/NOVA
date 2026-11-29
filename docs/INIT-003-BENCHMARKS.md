# INIT-003 — Reproducible MASQUE Benchmark Method

This document defines the first repeatable performance baseline. It is intentionally split into two tracks:

1. **Loopback microbenchmark:** isolates the CONNECT-UDP / QUIC / HTTP/3 implementation path on one Linux runner.
2. **Network-condition benchmark:** later runs use controlled RTT, loss, jitter, MTU, NAT and physical network conditions. Loopback numbers must not be used as a substitute for that track.

## Current harness

`spikes/masque-reference/cmd/benchmark` launches an in-process QUIC/HTTP/3 CONNECT-UDP proxy and a UDP echo socket bound only to IPv4 loopback. It runs concurrent independent QUIC connections, one CONNECT-UDP tunnel per worker.

The CI baseline uses five independent repetitions per payload/concurrency combination and reports median and min/max spread in its JSON summary. The CI baseline uses:
- Payload sizes: 64, 512 and 1200 bytes.
- Concurrency: 1 and 4 tunnels.
- Iterations: 250 request/response round trips per worker and repetition.
- QUIC/HTTP/3: quic-go with the pinned `masque-go v0.6.0 / quic-go v0.63.0` dependency graph.
- Destination: an ephemeral UDP echo socket on `127.0.0.1`; the test proxy rejects every other destination.
- Connection setup and one warm-up datagram are excluded from the measured interval.

Run locally from the Go module:

```sh
cd spikes/masque-reference
go run ./cmd/benchmark \
  -iterations 1000 \
  -payload-sizes 64,512,1200 \
  -concurrency 1,4,8,16 \
  -output ../../benchmark-results/connect-udp-loopback.json
```

The JSON report records Go version, OS/architecture, kernel release, CPU model and count, payload size, tunnel concurrency, repetition index, round-trip datagram count, one-way application-payload goodput, datagrams/s, RTT p50/p95/p99, process CPU time, Go heap allocation delta, heap system bytes and process maximum RSS. It includes median throughput and median p95 RTT summaries with min/max spread across repetitions.

## Metric definitions

- `throughput_mbps_one_way`: payload bytes successfully sent in one direction multiplied by eight and divided by measured elapsed time. It excludes IP, UDP, QUIC and HTTP/3 framing overhead.
- `datagrams_per_second`: successful echo round trips divided by measured elapsed time.
- `rtt_p50_ms`, `rtt_p95_ms`, `rtt_p99_ms`: elapsed time from client `WriteTo` until the matching echo is returned by `ReadFrom`.
- `process_cpu_time_ms`: process-wide user + system CPU time accumulated during the scenario. The HTTP/3 server and echo loop are in the same process, so this is not client-only CPU.
- `heap_alloc_delta_bytes` / `heap_sys_bytes_after`: Go runtime heap measurements.
- `process_max_rss_kb`: process maximum RSS reported by Linux `getrusage`; it is process-wide and cumulative, not isolated per scenario.

## Recorded CI baseline (2026-11-29)

The five-repetition baseline completed successfully in [GitHub Actions run 46238553040](https://github.com/colinqd/NOVA/actions/runs/46238553040), on commit `5174ddf0f0b38886eb54de1d1609921da6c3e619`. Runner metadata: Linux GitHub-hosted runner, Go 1.26.0, Intel Xeon 6975P-C CPU allocation (4 vCPU). The workflow artifact is `init-003-connect-udp-loopback-benchmark` (artifact ID `15301031557`, SHA-256 `3d2c8b367227f2932305de3b9e3f197b054a37529e528ce29d0b1fc2af638636`; retention 30 days from upload).

Median one-way application goodput by payload and concurrent tunnels:

| Payload | 1 tunnel | 4 tunnels |
|---:|---:|---:|
| 64 B | 9.29 Mbps | 27.55 Mbps |
| 512 B | 71.98 Mbps | 199.53 Mbps |
| 1200 B | 153.44 Mbps | 414.49 Mbps |

Median p95 RTT across all six scenarios is 0.095–0.140 ms. For 1200 B / 4 tunnels, the five-run goodput range is 345.82–417.01 Mbps and p95 RTT median is 0.140 ms (range 0.131–0.176 ms). These values describe only the in-process loopback harness on one ephemeral CI runner; they are not WAN, cellular, client-device, server-capacity or SLA measurements.

The workflow uploads `benchmark-results/connect-udp-loopback.json` as the `init-003-connect-udp-loopback-benchmark` artifact. Retain it with the run URL, commit SHA and runner metadata.

## Interpretation rules

- The first loopback result is a correctness/performance smoke baseline, not a product SLA or capacity estimate.
- Compare results only when runner architecture, vCPU allocation, Go toolchain, kernel, payload sizes, concurrency and iteration counts are aligned.
- The CI run performs five independent repetitions per scenario; repeat on controlled hardware before using values in a transport decision, and compare the median together with min/max spread.
- Avoid committing private network details, payload data or browsing destinations. The harness uses synthetic payloads only.
- The recorded table above is the actual five-repetition CI output. Treat it as a smoke baseline only; do not extrapolate to production.

## Remaining benchmark matrix

- Independent RFC 9298 peer interop is now passing (pinned Rust/quiche client to quic-go proxy); broaden the peer matrix before treating results as general implementation performance.
- Controlled RTT bands (e.g. 10/40/100 ms), loss (0/0.1/1/3%), jitter and reordering.
- MTU 1280/1350/1450 and IPv4/IPv6.
- Concurrency 1/10/100/500, with CPU/RSS and packet loss.
- Wi-Fi/cellular handover, NAT rebinding and server load.
- Comparative implementations and matching workload: Quinn/h3, quiche and any mature RFC 9298 implementation that passes the same interop suite.
