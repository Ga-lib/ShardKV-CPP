# ShardKV-CPP

A compact C++20 learning project exploring storage-engine and distributed-systems fundamentals.

## Implemented

- WAL-backed local key/value storage and ordered snapshots.
- Concurrent line-oriented TCP client server.
- Durable follower log with contiguous sequence numbers, CRC-32 checksums, bounded records, duplicate detection, and restart replay.
- Framed TCP replication transport with one request per connection.
- Leader-side durable ordered outbox with automatic sequence assignment, retry-safe acknowledgement checkpoints, and missing-sequence backfill.
- Consistent-hash key routing with configurable virtual nodes. Adding a node moves only keys whose ring ownership changes, rather than remapping keys through modulo arithmetic.
- Automated tests for local persistence, replica replay, TCP replication, duplicate retries, gaps, outbox recovery/backfill, and consistent-hash movement.

## Build

Requirements: CMake 3.20+, C++20 compiler, and POSIX sockets (Linux/macOS).

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

## Local key/value server

```bash
./build/shardkv-server ./data 7000
nc 127.0.0.1 7000
```

Commands: `PING`, `SET key value`, `GET key`, `DELETE key`, `FLUSH`, `INFO`. INFO reports the replication sequence and pending count when a follower is configured.

## Start a replica node

```bash
./build/shardkv-replica-node ./replica-data 7101
```

Each replica node stores its engine data and replication log under the supplied directory.

## Send a replication record manually

```bash
./build/shardkv-replicate 127.0.0.1 7101 1 PUT customer:42 "Ada Lovelace"
./build/shardkv-replicate 127.0.0.1 7101 2 DELETE customer:42 -
```

## Durable leader outbox

The `LeaderOutbox` assigns contiguous sequence numbers and appends records to a local log before attempting delivery. Call `replicate_pending(endpoint)` to deliver unacknowledged records in order. If a follower applied a record but its response was lost, retrying the same sequence is safe: the follower returns `DUPLICATE`. A `GAP` response pauses delivery without advancing the acknowledgement checkpoint. The outbox retains acknowledged records; automatic compaction is deliberately not enabled. Writes are flushed through C++ streams, but the implementation does not call `fsync`; it is intended to survive process restarts, not to promise power-loss durability.

The ordinary client server can enable this path by supplying a follower host and port:

```bash
./build/shardkv-replica-node ./follower-data 7101
./build/shardkv-server ./leader-data 7000 127.0.0.1 7101
```

With the optional follower endpoint configured, SET/DELETE append to the leader outbox, update the local engine, and are delivered by a managed background retry worker. On startup, the leader reconciles each key's latest outbox state into its local engine before starting delivery. Replication is asynchronous: a successful client response confirms the local write path, not follower acknowledgement. Writes continue locally while the follower is unavailable, and pending records retry when connectivity returns.

The outbox log and acknowledgement checkpoint are fsynced before their progress is reported. The outbox still has no automatic compaction. This path does not provide leader election, quorum acknowledgements, or consensus.

## Consistent-hash routing and gateway

The `shardkv::routing::Partitioner` builds a consistent-hash ring with configurable virtual nodes (128 by default). Node IDs must be unique. Every process must use the same node IDs and virtual-node count to produce the same ownership mapping.

Create a node list with one `id,host,port` row per storage server:

```text
node-a,127.0.0.1,7001
node-b,127.0.0.1,7002
node-c,127.0.0.1,7003
```

Start the gateway:

```bash
./build/shardkv-gateway ./nodes.csv 7000
nc 127.0.0.1 7000
```

The gateway routes SET/GET/DELETE by key to the ring owner. PING is answered locally; FLUSH is sent to the node selected by the reserved control key. All gateway processes must share identical node configuration. Configuration changes require coordinated restarts.

### Offline key rebalancing

Stop every storage server before running migration. Create old and new configuration files with rows in the form `id,data-dir,host,port`. Include the same node IDs and data directories for nodes that remain in the cluster:

```text
# old-nodes.csv
node-a,./data-a,127.0.0.1,7001
node-b,./data-b,127.0.0.1,7002

# new-nodes.csv
node-a,./data-a,127.0.0.1,7001
node-b,./data-b,127.0.0.1,7002
node-c,./data-c,127.0.0.1,7003
```

Run `./build/shardkv-rebalance old-nodes.csv new-nodes.csv`. The tool copies each moved value to its new owner before deleting the old copy. This ordering makes reruns safe after interruption. It is an offline migration utility, not live online rebalancing: servers must remain stopped, and operators must update gateway configuration only after migration completes.

## Storage durability notes

Snapshots use a versioned checksummed format with a WAL byte boundary. A flush fsyncs the snapshot, atomically renames it, fsyncs the directory, truncates the WAL, fsyncs the truncated WAL, and publishes a zero boundary. Recovery skips only the WAL prefix already represented by the snapshot. If the process stops between truncation and publishing the zero boundary, startup detects the missing/truncated WAL and repairs the boundary before accepting writes. Each WAL append is fsynced before the in-memory state changes. The original length-prefixed snapshot format remains readable.

## Design documentation

- [Architecture and consistency model](docs/architecture.md)
- [Failure model and operational limits](docs/failure-model.md)

## Scope and limitations

This is an educational system, not a production database. It does not claim strong consistency, leader election, quorum writes, distributed transactions, authentication, or benchmark performance. The TCP server and replication transport are separate programs.

## Remaining engineering work

1. Integrate the outbox with the ordinary client write path and run a managed replication worker.
2. Add sequence-aware snapshots, safe WAL truncation, and explicit fsync semantics.
3. Add data migration/rebalancing when the configured node membership changes.
4. Expand failure injection, replica restart, and network-partition tests.
5. Add read/write-mix, latency-percentile, and multi-node benchmarks. The current optional benchmark is only a sequential local PUT-plus-snapshot baseline.

## Optional benchmark

Build with `-DSHARDKV_BUILD_BENCHMARKS=ON`, then run:

```bash
./build/shardkv-benchmark 50000
```

The benchmark runs a configurable concurrent 80% GET / 20% PUT workload against a single local engine. It reports throughput and p50/p95/p99 operation latency, including fsynced WAL writes and a final snapshot. Example: `./build/shardkv-benchmark 100000 4`. This is a single-process local baseline, not a distributed benchmark or a comparative performance claim. Record compiler, build type, CPU, storage device, and run count when publishing results.

## License

MIT. See [LICENSE](LICENSE).
