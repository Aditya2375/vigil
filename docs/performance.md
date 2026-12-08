# Broker latency

See [the security evaluation](evaluation.md) for per-cohort measurements on
the matrix release. Public benign Replay had broker-call p50/p99 of 7.59/22.60
ms. The live AWS public cohort had p50/p99 of 16.31/44.11 ms. These are
Sentinel runner measurements and exclude model generation.

The audit path synchronously writes records for crash durability. Disk latency
and concurrency affect production throughput. Standalone compute timings from
earlier implementations are historical and should not be used as release
capacity measurements.
