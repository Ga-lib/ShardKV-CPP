# Architecture and consistency model

## Process layout

ShardKV is a single-writer-per-partition educational storage system. A typical partition has:

- One client-facing shardkv-server process.
- One local Engine with an fsynced write-ahead log and checksummed snapshots.
- Optionally, a LeaderOutbox and background replication worker.
- One follower shardkv-replica-node with its own Engine and sequence-checked replica log.
- A shardkv-gateway that uses the same configured consistent-hash ring to route key operations.

The gateway and each server must use matching node IDs and virtual-node counts. The gateway does not discover membership or move data automatically.

## Raft cluster mode

The experimental `shardkv-raft-node` executable runs a fixed-membership Raft node. Each process owns a durable `RaftMetadataStore`, checksummed `RaftLog`, durable commit index, last-applied index, local Engine, RPC listener, and client listener. `RaftClusterRuntime` runs randomized election deadlines, campaigns, heartbeats, and per-peer replication. RequestVote and AppendEntries use bounded, length-delimited, CRC-checked TCP frames. The listener uses a fixed worker pool and bounded queue.

The runtime checks that its peer endpoints match the IDs configured in `RaftNode`. A granted vote is persisted before the response. A valid-term AppendEntries request resets the follower election deadline, checks the previous log index and term, reconciles an uncommitted suffix, and advances the durable commit index. When a state machine is attached, committed entries are applied in order and the last-applied marker is persisted after each durable Engine mutation.

On the leader, each peer has a `nextIndex` and `matchIndex`. The leader sends heartbeats and batches of at most 64 entries. Successful responses advance peer match progress; failed responses backtrack nextIndex. The leader advances commit only when a majority has replicated an entry from its current term. The commit index is persisted before the local state machine applies the committed prefix.

The Raft client protocol sends SET and DELETE through `RaftClusterRuntime::propose`. The command is validated, appended to the durable Raft log, and returned to the client only after quorum commit and local application. Writes sent to followers are rejected. GET reads the local Engine and has no ReadIndex or lease barrier; follower reads can lag, and even leader reads are not guaranteed linearizable during a partition or leadership transition. Clients must discover the current leader themselves.

Membership is static. All nodes must be started with the same peer IDs and endpoints. A three-node cluster tolerates one unavailable node for quorum writes; a two-node cluster cannot make progress after either node is lost. There is no dynamic membership, Raft-log snapshot installation/compaction, TLS, peer authentication, or formal safety proof. The runtime is for controlled experiments, not production deployment.

## Asynchronous outbox mode

The separate `shardkv-server` plus `LeaderOutbox` path remains available for single-writer asynchronous replication:

1. Append the operation with the next contiguous sequence to the leader outbox.
2. Flush and fsync the outbox record.
3. Append and fsync the local Engine WAL record.
4. Update the in-memory index and return success to the client.
5. The background worker sends pending records in order.
6. The follower applies the operation, appends/fsyncs its replica log, and acknowledges the sequence.
7. The leader persists/fsyncs its acknowledgement checkpoint.

The outbox is replayed on leader startup to reconcile each key's latest state into the local engine. Once the follower acknowledgement checkpoint advances, `LeaderOutbox::compact()` can atomically replace the log with a versioned file containing the retained suffix and its sequence base. Recovery requires the checkpoint to be at least that base. Follower retries are idempotent. Reusing a sequence with different contents is rejected.

## Read and consistency behavior

- In Raft mode, SET/DELETE success means a majority committed the entry and the leader applied it locally. It does not mean every follower has already applied it.
- In Raft mode, GET reads local state. Follower reads can lag; there is no linearizable read barrier.
- In asynchronous outbox mode, successful writes mean the leader's outbox and local WAL were fsynced. They do not wait for follower acknowledgement.
- The two replication modes must not share a data directory.
- The gateway does not discover Raft leaders. Do not route Raft writes through a static hash owner unless that owner is the current leader.

## Snapshot and WAL protocol

A versioned snapshot contains the complete key/value index, a checksum, and the byte boundary of the WAL represented by the snapshot. Flush ordering is:

1. Write and fsync a temporary snapshot.
2. Atomically rename it and fsync the containing directory.
3. Truncate and fsync the WAL.
4. Publish a snapshot with a zero WAL boundary.

Recovery skips the WAL prefix covered by the snapshot. If a process stops after WAL truncation but before publishing the zero boundary, startup repairs the boundary before accepting writes. Legacy snapshots remain readable.

## Offline membership migration

shardkv-rebalance compares old and new consistent-hash rings. It copies a value to the new owner before deleting the old copy. Re-running after interruption is safe. All storage servers must be stopped; this is not an online migration protocol.
