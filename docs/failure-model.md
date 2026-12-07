# Failure model and operational limits

## Covered by tests

- Raft persistent metadata starts at term zero, survives restart, enforces monotonic terms and one vote per term, and rejects truncated or checksum-corrupt state.
- Raft log entries are checksummed and survive restart; suffix replacement is atomically published.
- RequestVote rejects stale terms and stale candidate logs, grants at most one vote per term, and persists granted votes.
- AppendEntries validates previous-log index/term, rejects stale leaders, reconciles conflicting uncommitted suffixes, protects committed entries, and can apply its durable committed prefix to the Engine.\n- RaftNode role transitions persist self-votes, require a majority before leader promotion, and step down on higher-term responses.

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

- Raft RequestVote and AppendEntries currently exist as in-process handlers only. They are not transported between nodes or integrated with the production write path.
- Commit index is currently in-memory in the AppendEntries handler; durable commit-index recovery and applying committed log entries to the Engine are not implemented.
- There is no election timer/campaign loop, quorum-based leader promotion, leader lease, distributed fencing token, or split-brain prevention. The directory lock protects only one local data directory; it is not a distributed leader lock.
- No automatic failover or promotion of a follower.
- No online rebalancing or dual-write handoff during membership changes.
- No distributed transactions, multi-key atomicity, or cross-shard ordering.
- No TLS, client authentication, authorization, or encryption at rest.
- No multi-host chaos testing or verified power-loss testing on physical storage.
- No promise that a follower is current when a client receives a successful write response.
- No production SLO or benchmark claim.

## Safe operating procedure

1. Use one designated writer per partition.
2. Keep the gateway and storage nodes on identical ring configuration.
3. Monitor pending outbox records and follower availability.
4. Back up node data directories before membership changes.
5. Stop all storage servers before running shardkv-rebalance.
6. Validate the new node configuration before restarting the gateway and servers.
7. Do not promote a follower manually without first fencing the old writer and reconciling sequence state.
