# ShardKV-CPP

A compact C++20 learning project for the core ideas behind a distributed key-value storage engine.

ShardKV-CPP currently provides a persistent local key-value engine, an append-only write-ahead log (WAL), sorted-table (SSTable) snapshots, crash recovery, and a concurrent TCP text server. The repository is structured so replication and sharding can be added as later milestones; those features are not represented as complete in this first version.

## Implemented in this version

- **WAL-first writes:** mutations are appended to the log before the in-memory state changes.
- **Recovery:** the engine replays valid WAL records on startup and ignores an incomplete trailing record.
- **SSTable snapshots:** flush writes the current ordered state to a temporary file and atomically renames it.
- **Concurrent TCP clients:** a small line-oriented server handles clients on separate threads.
- **Simple protocol:** `SET key value`, `GET key`, `DELETE key`, `FLUSH`, and `PING`.
- **Tests:** storage persistence/recovery and basic command parsing.

## Build

Requirements: CMake 3.20+, a C++20 compiler, and POSIX sockets (Linux/macOS).

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

## Run

Start the server:

```bash
./build/shardkv-server ./data 7000
```

Connect with netcat:

```bash
nc 127.0.0.1 7000
PING
SET language cpp
GET language
DELETE language
FLUSH
```

Each command is one newline-terminated request. Responses are newline-terminated. Values may contain spaces; keys may not.

## Storage layout

The data directory contains:

- `wal.log`: append-only records used for recovery.
- `snapshot.sst`: sorted key/value snapshot written by `FLUSH`.

The initial implementation keeps the latest state in memory and writes a complete sorted snapshot. It is intentionally a small educational baseline, not a production LSM-tree: it does not yet implement leveled compaction, bloom filters, checksums, replication, consensus, sharding, or network authentication.

## Protocol

| Request | Response |
|---|---|
| `PING` | `PONG` |
| `SET key value` | `OK` |
| `GET key` | `VALUE value` or `NOT_FOUND` |
| `DELETE key` | `OK` |
| `FLUSH` | `OK` |
| Invalid request | `ERROR message` |

## Engineering notes

- WAL records are length-prefixed and include an operation byte.
- A write is acknowledged only after its WAL record has been flushed.
- Snapshot replacement uses a temporary file followed by rename.
- The server is a simple thread-per-connection implementation intended for experimentation, not high-throughput deployment.

## Roadmap

1. Add record checksums and configurable WAL sync policies.
2. Replace the single snapshot with immutable SSTable generations.
3. Add a background compaction worker and tombstone retention.
4. Add a replication protocol with sequence numbers and replay protection.
5. Add partition routing and failure-injection tests.
6. Benchmark throughput and tail latency with reproducible workloads.

## License

MIT. See [LICENSE](LICENSE).
