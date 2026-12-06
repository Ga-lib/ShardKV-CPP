# ShardKV-CPP

A compact C++20 learning project exploring storage-engine and distributed-systems fundamentals.

## Implemented

- WAL-backed local key/value storage and ordered snapshots.
- Concurrent line-oriented TCP client server.
- Durable follower log with contiguous sequence numbers, CRC-32 checksums, bounded records, duplicate detection, and restart replay.
- Framed TCP replication transport with one request per connection.
- Retry/reconnect behavior: sender retries connection failures; repeating a sequence is safe because the follower recognizes duplicates.
- Deterministic key-to-node routing using FNV-1a 64-bit hashing and a configured node list.
- Automated tests for local persistence, replica replay, TCP replication, duplicate retries, gaps, unavailable nodes, and deterministic routing.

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
``

Commands: `PING`, `SET key value`, `GET key`, `DELETE key`, `FLUSH`.

## Start a replica node

```bash
./build/shardkv-replica-node ./replica-data 7101
``

Each replica node stores its engine data and replication log under the supplied directory.

## Send a replication record

```bash
./build/shardkv-replicate 127.0.0.1 7101 1 PUT customer:42 "Ada Lovelace"
./build/shardkv-replicate 127.0.0.1 7101 2 DELETE customer:42 -
``

The sender opens a TCP connection per record and retries connection failures. If a response is lost after the follower has committed a record, rerunning the exact same sequence is safe: the follower responds `DUPLICATE`. A `GAP` response means earlier sequence numbers must be delivered first. The transport uses a bounded binary frame with a CRC-32 checksum.

This is a transport and follower persistence baseline. It does not yet provide a durable leader-side outbox, automatic log backfill, leader election, quorum acknowledgements, or consensus.

## Deterministic routing

The `shardkv::routing::Partitioner` accepts an ordered node list. It hashes a key with FNV-1a 64-bit and maps the result to a node index. Every process must use the same node order to obtain the same mapping. This simple modulo scheme can remap many keys when the node count changes; consistent hashing is a future improvement. The current CLI tools do not yet transparently proxy ordinary GET/SET commands through the router.

## Scope and limitations

This is an educational system, not a production database. It does not claim strong consistency, leader election, quorum writes, distributed transactions, authentication, or benchmark performance. The TCP server and replication transport are separate programs.

## Next milestones

1. Add a leader-side durable outbox and automatic missing-sequence backfill.
2. Add consistent-hash routing and a client gateway that routes key operations.
3. Add multi-process failure/restart integration tests and operational metrics.
4. Add sequence-aware snapshots and safe log truncation.
5. Add reproducible workload benchmarks.

## License

MIT. See [LICENSE](LICENSE).
