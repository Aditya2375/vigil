# Performance

Measured with `scripts/bench.py` in the build container (1 vCPU, 1 GB RAM).

## Decision latency (compute, stable across runs)

| metric | value |
| --- | --- |
| p50 | ~0.2-0.35 ms |
| mean | ~0.3 ms |
| p99 | ~1.1-3.9 ms |

The pipeline is deterministic string matching and policy checks - no
network, no model in the default path. The optional caution-only model adds
nothing measurable (p50 0.16 ms vs 0.17 ms with it enabled), because only
gray-zone calls invoke it.

## Throughput (durability-bound, environment-dependent)

Every audit record is fsync'd before the call returns: a tamper-evident log
that loses its last records on a crash is not tamper-evident. Sustained
throughput is therefore bounded by the disk's fsync latency, not by the
pipeline. On the shared sandbox disk we observed anywhere from ~220 to
~4,200 calls/s back-to-back on identical code; the same runs show unchanged
p50 compute latency. On any normal server disk, expect thousands of calls/s
single-threaded, and the engine is thread-safe for more.

Against the Sentinel Sandbox budget (30 s per call) even the worst observed
figure leaves four orders of magnitude of headroom.

## Where the time goes

cProfile over 400 sustained calls: ~80% audit fsync, everything else
(identity, detectors, decision, trust) shares the rest. If a deployment ever
needs raw speed over crash durability, the fsync policy is one function
(`AuditLog.record`); we ship the durable default on purpose.
