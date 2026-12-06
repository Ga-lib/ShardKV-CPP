# ShardKV-CPP

A compact C++20 learning project for the core ideas behind a distributed key-value storage engine.

ShardKV-CPP currently provides a persistent local key-value engine, an append-only write-ahead log (WAL), sorted-table snapshots, a concurrent TCP text server, and a durable follower-side replication log with sequence checks and replay recovery.

## Implemented

- **WAL-first local writes:** mutations are appended before the in-memory state changes.
- **Recovery:** local storage replays valid WAL records on startup.
- **Snapshots:** flush writes the current ordered state to a temporary file and renames it.
- **Concurrent TCP clients:** a line-oriented command server handles clients on separate threads.
- **Follower replication log:** bounded records carry sequence numbers, operation types, payload lengths, and CRC-32 checksums.
- **Replay protection:** duplicate sequence numbers are ignored; gaps are rejected.
- **Replica restart recovery:** contiguous replication records replay into a dedicated local Engine. An incomplete trailing frame is truncated to the last valid record.
- **Tests:** storage persistence, command parsing, duplicate/gap handling, replication replay, and restart recovery.

## Build

Requirements: CMake 3.20+, a C++20 compiler, and POSIX sockets (Linux/macOS).

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

## Run the local TCP server

```bash
./build/shardkv-server ./data 7000
nc 127.0.0.1 7000
``

Commands: `PING`, `SET key value`, `GET key`, `DELETE key`, and `FLUSH`.

## Replication log baseline

The follower-side `shardkv::replication::ReplicaLog` accepts ordered records from a future transport layer. Sequence numbers start at one and must be contiguous.

- A sequence at or below the current sequence returns `Duplicate`.
- A sequence greater than the next expected sequence returns `Gap`.
- The next expected sequence is appended and flushed before applying the mutation to the local Engine.
- Each frame is bounded to 1 MiB per key/value field and protected by CRC-32.
- Startup verifies checksums and contiguous sequence numbers, replays valid records, and removes an incomplete trailing frame.

Use a dedicated Engine data directory for each replica. This log is a follower-side persistence primitive, not yet a complete inter-node replication service. TCP replication transport, leader selection, reconnect/backfill, and distributed membership are not implemented.

## Scope and limitations

This is an educational baseline, not a production database or a consensus system. It does not claim strong consistency, leader election, quorum writes, distributed transactions, sharding, SSTable compaction, authentication, or benchmark performance. The existing client TCP server is separate from the replication log.

## Roadmap

1. Add a framed TCP replication transport and reconnect/backfill behavior.
2. Add deterministic key-based partition routing across configured nodes.
3. Add failure-injection and multi-process integration tests.
4. Add sequence-aware snapshots and safe log truncation.
5. Add reproducible throughput and tail-latency benchmarks.

## License

MIT. See [LICENSE](LICENSE).
