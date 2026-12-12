# Production capacity and SLO qualification

This plan defines how to measure ShardKV on a named target deployment. It
intentionally contains no fabricated throughput, latency, availability, or
hardware claims. A production SLO is an agreed acceptance target, not a value
inferred from a GitHub-hosted loopback benchmark.

## 1. Freeze the qualification profile

Before running a test, record and approve:

- Exact commit SHA, build type, compiler/version, CMake options, and binary SHA-256.
- Node count, voter/learner topology, CPU model/count, RAM, storage model,
  filesystem, mount options, kernel, NIC, link speed, and network topology.
- Client count, connection reuse, request mix, key/value sizes, key distribution,
  read/write ratio, concurrency, arrival model, and test duration.
- TLS/mTLS, CRL, encryption, keyring, snapshot, and backup settings.
- Expected dataset size, retention, growth rate, and restart/recovery objective.
- SLO owner, measurement window, and the exact thresholds for each metric.

Do not change hardware, configuration, workload, or test version midway through
a comparison. Record any unavoidable changes as a separate run.

## 2. SLO definition sheet

Fill and approve this table before collecting acceptance results. A blank
threshold means the SLO is not yet defined and the gate cannot pass.

| Signal | Required target | Measurement |
|---|---|---|
| Successful request availability | Set by service owner | Successful eligible requests / eligible requests |
| Write acknowledgement latency | p50, p95, p99 limits | Client-side end-to-end latency |
| Linearizable read latency | p50, p95, p99 limits | Client-side end-to-end latency |
| Error rate | Maximum percentage | Timeouts, rejected requests, and unexpected failures, reported separately |
| Sustained throughput | Minimum ops/s at stated mix | Completed successful operations / elapsed time |
| Commit/apply lag | Maximum entries and age | Per-node commit index minus last-applied index, plus time lag |
| Failover recovery | Maximum seconds | Leader loss to successful quorum write on replacement leader |
| Follower catch-up | Maximum seconds | Partition heal to follower reaching committed index |
| Snapshot/backup | Maximum duration and size | Start to verified, restorable artifact |
| Restore / RTO | Maximum time | Restore start to verified service readiness |
| Data loss / RPO | Explicit permitted value | Reconcile acknowledged writes against recovered state |

For each SLO, define the observation window, exclusions, percentile method,
minimum sample count, and whether the target applies during normal operation,
degraded operation, or recovery. Never mix failed requests into latency
percentiles without reporting them separately.

## 3. Test matrix

Run each profile at least three times from a clean, documented state. Preserve
all raw output and summarize variance; do not report only the best run.

1. **Baseline:** warmed-up cluster, representative dataset, stable network,
   production security settings, and steady mixed workload.
2. **Load ramp:** increase offered load in controlled steps until the first
   SLO fails. Record the saturation point and resource bottleneck.
3. **Soak:** sustain the approved expected peak workload for at least one hour.
   Track latency drift, memory growth, file descriptors, disk space, WAL growth,
   compaction, snapshot activity, and follower lag.
4. **Read/write profiles:** test read-heavy, write-heavy, and approved
   production mix independently.
5. **Large values and skew:** test the approved value-size distribution, hot
   keys, skewed partitions, and realistic key cardinality.
6. **Degraded network:** introduce documented latency, loss, and reordering on
   the dedicated cluster network; record availability, commit progress, and
   recovery behavior.
7. **Node loss and recovery:** remove a leader and a follower in separate runs.
   Measure failover, quorum write availability, rejoin, and catch-up.
8. **Snapshot and backup:** measure snapshot creation/transfer, encrypted
   backup, signature/integrity verification, and restore under representative
   data volume.
9. **Restart/recovery:** restart each node and measure recovery time, replay
   duration, and convergence. Do not call this physical power-loss testing.
10. **Security overhead:** compare identical workloads with the approved TLS,
    encryption, and authorization configuration enabled. This is a measurement,
    not permission to disable security in the acceptance profile.

## 4. Metrics and evidence

Capture synchronized client and server timestamps. Collect at minimum:

- Client offered/completed requests, successes, timeouts, errors, retries,
  latency histogram, and request IDs.
- Per-node CPU, RSS, memory pressure, file descriptors, disk utilization,
  read/write latency, fsync latency, queue depth, network throughput,
  retransmits, drops, and interface errors.
- Raft role, term, leader changes, commit index, last-applied index, peer
  health, request failures, and follower lag.
- WAL/snapshot/backup bytes, compaction duration, restore duration, and
  certificate/key identifiers (never secret material).
- Host inventory, exact configuration with secrets redacted, test commands,
  raw logs, tool versions, and all artifact hashes.

Keep raw time-series data and client logs. A dashboard screenshot alone is not
sufficient evidence.

## 5. Acceptance report

For each run, publish:

- Run ID, UTC start/end, commit and binary hashes, hardware inventory, and
  workload profile.
- Approved SLO table alongside measured values and pass/fail for each SLO.
- Throughput/latency/error graphs and resource saturation analysis.
- Degraded-mode, failover, catch-up, backup, and restore observations.
- All deviations, failed runs, excluded intervals, and reasons.
- Artifact index with SHA-256 hashes and an independent reviewer sign-off.

A gate passes only if all pre-approved SLOs pass on the target profile across
the required repeat runs, and all failed or excluded samples are explained.
Do not extrapolate from loopback, synthetic small datasets, a single run, or a
different hardware profile.

## 6. Current evidence boundary

The repository's five-minute three-node CI workload uses loopback aliases on a
single GitHub-hosted runner. It is useful as a regression/chaos check. It does
not establish production throughput, capacity, availability, SLO compliance,
WAN behavior, or hardware durability. The CI benchmark intentionally has no
production timing threshold.
