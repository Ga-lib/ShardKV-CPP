# Architecture and consistency model

## Process layout

ShardKV is a single-writer-per-partition educational storage system. A typical partition has:

- One client-facing shardkv-server process.
- One local Engine with an fsynced write-ahead log and checksummed snapshots.
- Optionally, a LeaderOutbox and background replication worker.
- One follower shardkv-replica-node with its own Engine and sequence-checked replica log.
- A shardkv-gateway that uses the same configured consistent-hash ring to route key operations.

The gateway and each server must use matching node IDs and virtual-node counts. The gateway does not discover membership or move data automatically.

## Raft metadata groundwork

`RaftMetadataStore` durably records `currentTerm` and `votedFor` in a checksummed, atomically replaced file. It fsyncs the temporary file before rename and fsyncs the parent directory after publication. Terms cannot move backwards, and a persisted vote cannot be changed or cleared within the same term. The protocol groundwork now also includes a durable, checksummed `RaftLog` and unit-level `RequestVoteHandler` / `AppendEntriesHandler` implementations. RequestVote enforces term, vote-once, and candidate-log freshness rules. AppendEntries checks the previous index/term, reconciles conflicting uncommitted suffixes, refuses to overwrite committed entries, and advances an in-memory follower commit index up to `min(leaderCommit, lastLogIndex)`. These components are not yet exposed over the network or connected to the existing client write path. Commit-index persistence and applying committed commands to the Engine are implemented for the in-process follower path. `RaftNode` now provides a fixed-membership role/election core: durable self-votes, majority promotion, and higher-term step-down. `RaftClusterRuntime` now owns a bounded RPC listener, randomized election scheduling, periodic heartbeats, per-peer log catch-up, quorum commit advancement, and a proposal API that waits for quorum commit before returning. The legacy asynchronous `LeaderNode` remains a separate path and is not silently treated as consensus-backed. Runtime membership is fixed at startup. Transport currently has checksums and bounded frames but no TLS or peer authentication; operational hardening and broader failure testing remain outstanding.

## Write path

When replication is enabled, a client SET or DELETE is serialized by the leader node:

1. Append the operation with the next contiguous sequence to the leader outbox.
2. Flush and fsync the outbox record.
3. Append and fsync the local Engine WAL record.
4. Update the in-memory index and return success to the client.
5. The background worker sends pending records in order.
6. The follower applies the operation, appends/fsyncs its replica log, and acknowledges the sequence.
7. The leader persists/fsyncs its acknowledgement checkpoint.

The outbox is replayed on leader startup to reconcile each key's latest state into the local engine. Once the follower acknowledgement checkpoint advances, `LeaderOutbox::compact()` can atomically replace the log with a versioned file containing the retained suffix and its sequence base. Recovery requires the checkpoint to be at least that base. Follower retries are idempotent. Reusing a sequence with different contents is rejected.

## Read and consistency behavior

- GET through the gateway is routed to the configured key owner.
- A successful write response means the leader's outbox and local WAL have been fsynced. It does not mean the follower has acknowledged the write.
- Reads from the leader may observe a write before the follower does.
- The follower may lag while disconnected; pending writes are retried in order after reconnection.
- This is asynchronous single-leader replication. It is not quorum replication, consensus, or a linearizable multi-replica database.
- The project assumes one active writer for a partition. There is no leader election or split-brain protection.

## Snapshot and WAL protocol

A versioned snapshot contains the complete key/value index, a checksum, and the byte boundary of the WAL represented by the snapshot. Flush ordering is:

1. Write and fsync a temporary snapshot.
2. Atomically rename it and fsync the containing directory.
3. Truncate and fsync the WAL.
4. Publish a snapshot with a zero WAL boundary.

Recovery skips the WAL prefix covered by the snapshot. If a process stops after WAL truncation but before publishing the zero boundary, startup repairs the boundary before accepting writes. Legacy snapshots remain readable.

## Offline membership migration

shardkv-rebalance compares old and new consistent-hash rings. It copies a value to the new owner before deleting the old copy. Re-running after interruption is safe. All storage servers must be stopped; this is not an online migration protocol.
