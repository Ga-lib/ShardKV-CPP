# Failure model and operational limits

## Covered by tests

- Raft persistent metadata starts at term zero, survives restart, enforces monotonic terms and one vote per term, and rejects truncated or checksum-corrupt state.
- Raft log entries are checksummed and survive restart; suffix replacement is atomically published.
- Raft snapshot envelopes persist the last-included index/term and opaque state with a checksum, size bound, monotonic metadata checks, and fsync/atomic-rename publication. Recovery rejects truncation and corruption.
- RequestVote rejects stale terms and stale candidate logs, grants at most one vote per term, and persists granted votes.
- AppendEntries validates previous-log index/term, rejects stale leaders, reconciles conflicting uncommitted suffixes, protects committed entries, and can apply its durable committed prefix to the Engine.
- RaftNode role transitions persist self-votes, require a majority before leader promotion, and step down on higher-term responses.
- The TCP Raft runtime elects a leader, replicates and commits a client write on a majority, and elects a replacement after the current leader is stopped.

- Process restart and WAL replay.
- Exclusive advisory lock prevents two Engine instances from opening the same data directory concurrently; the lock is released on clean close and automatically by the OS after process exit.
- Torn trailing WAL records.
- Snapshot checksum validation and legacy snapshot loading.
- Crash window where a snapshot is published before the covered WAL is truncated.
- Leader restart after an outbox record is appended but before local application.
- Follower unavailable at startup, followed by reconnection and ordered delivery.
- Duplicate replication requests and conflicting duplicate sequence payloads.
- Sequence gaps and follower restart recovery.
- Gateway routing across multiple local storage processes.
- Offline rebalancing, including a pre-copied key and idempotent rerun.
- TCP servers use fixed-size worker pools and bounded pending-connection queues.
- SIGINT/SIGTERM stops accepting new connections and joins worker threads; active request handlers may finish or exit on their configured receive timeout.
- Integration tests verify clean process exit after SIGTERM for replica, storage, and gateway processes.

## Not guaranteed

- Membership is fixed at startup. There is no dynamic membership change protocol or joint-consensus transition.
- Raft snapshots can restore the state machine and Raft logs can durably compact a prefix while retaining its global index and term. InstallSnapshot RPC and automatic leader-side snapshot scheduling are not yet implemented. Do not compact a live cluster while any follower may need the removed prefix.
- Election, RPC, heartbeat, replication, and quorum commit are implemented in the experimental `shardkv-raft-node` runtime. Tests cover three-node election, quorum writes, and a replacement leader after stopping the original leader. They do not constitute a formal Raft proof or exhaustive partition/packet-loss testing.
- Client requests sent to followers are rejected; there is no automatic leader redirect or discovery protocol. Leader GET requests first require a committed current-term no-op and then a fresh quorum confirmation before reading. The read fails closed without a majority.
- The older `shardkv-server` plus `LeaderOutbox` mode remains asynchronous single-writer replication. It does not provide Raft quorum semantics.
- Raft RPC uses bounded, checksummed TCP frames but has no TLS, peer authentication, client authentication, or authorization. Do not expose it to untrusted networks.
- No distributed transactions, multi-key atomicity, cross-shard ordering, online rebalancing, or dual-write membership handoff.
- No encryption at rest, production SLO, multi-host chaos test suite, or physical power-loss certification.

## Operating modes

- **Asynchronous mode:** `shardkv-server` with an optional follower endpoint uses the durable outbox. Designate one writer per partition and expect follower lag.
- **Experimental Raft mode:** run three or more `shardkv-raft-node` processes with identical static membership. SET/DELETE responses wait for a quorum commit. A two-node cluster cannot make progress after losing either node because it cannot form a majority.
- Do not run asynchronous outbox replication and Raft replication against the same data directory.

## Safe operating procedure

1. In asynchronous mode, use one designated writer per partition. In Raft mode, keep the configured membership identical on every node.
2. Keep the gateway and storage nodes on identical ring configuration.
3. Monitor pending outbox records and follower availability.
4. Back up node data directories before membership changes.
5. Stop all storage servers before running shardkv-rebalance.
6. Validate the new node configuration before restarting the gateway and servers.
7. In Raft mode, connect writes to the elected leader; follower writes are rejected. Do not manually change membership or reuse a node ID without a coordinated recovery plan.
