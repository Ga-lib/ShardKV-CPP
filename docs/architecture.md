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

The experimental `shardkv-raft-node` executable runs a Raft node. Each process owns a durable `RaftMetadataStore`, checksummed `RaftLog`, durable commit index, last-applied index, local Engine, RPC listener, and client listener. `RaftClusterRuntime` runs randomized election deadlines, campaigns, heartbeats, and per-peer replication. All six peer RPCs (RequestVote, AppendEntries, InstallSnapshot, BeginSnapshot, SnapshotChunk, and FinishSnapshot) use bounded, length-delimited, CRC-checked frames. When configured, mutual TLS protects these RPCs: peers present CA-trusted certificates, and certificate URI SAN identities are checked against the Raft node IDs in the RPC. The listener uses a fixed worker pool and bounded queue. Set `SHARDKV_METRICS_PORT` to enable a loopback-only HTTP listener exposing `/healthz`, `/readyz`, and Prometheus `/metrics`; readiness requires a known leader and zero apply lag. Raft peer TLS contexts can be refreshed on SIGHUP: the runtime validates replacement client and server contexts before publishing either, and the RPC server snapshots the active context for each new connection. Existing sessions continue with their original context; a failed replacement leaves the active contexts unchanged. Updated PEM certificate, key, CA, and CRL files must be atomically published at their configured paths before signaling the process.

The runtime checks that its peer endpoints match the IDs configured in `RaftNode`. A granted vote is persisted before the response. A valid-term AppendEntries request resets the follower election deadline, checks the previous log index and term, reconciles an uncommitted suffix, and advances the durable commit index. When a state machine is attached, committed entries are applied in order and the last-applied marker is persisted after each durable Engine mutation.

On the leader, each peer has a `nextIndex` and `matchIndex`. The leader sends heartbeats and batches of at most 8 entries. Successful responses advance peer match progress; failed responses backtrack nextIndex. The leader advances commit only when a majority has replicated an entry from its current term. The commit index is persisted before the local state machine applies the committed prefix.

The Raft client protocol sends SET and DELETE through `RaftClusterRuntime::propose`. The command is validated, appended to the durable Raft log, and returned to the client only after quorum commit and local application. Writes and reads sent to followers are rejected with a leader hint. A GET sent to the leader uses `RaftClusterRuntime::linearizable_get`: it commits a current-term no-op barrier, confirms a fresh quorum in the same term, and only then reads the state machine. The read fails closed if leadership changes, the barrier times out, or a quorum cannot be confirmed. Clients must discover the current leader themselves.

Voter membership is stored as stable or joint configuration. A committed configuration log entry is persisted separately from KV state; followers activate it after AppendEntries application, and nodes recover it before campaigning after restart. `RaftClusterRuntime::change_configuration` registers the prospective endpoint set, commits the joint phase under dual majorities, then commits the stable successor. Replication progress and active peer endpoints are synchronized from the committed configuration. The operation can resume after restart when the same target is supplied while the cluster remains joint. Each participating node must know the endpoints for the old/new voter union before the transition; there is no endpoint gossip or discovery. The server binary does not expose a remote membership-admin RPC, so an embedding control plane must call the C++ API on the current leader. New nodes must be bootstrapped with the current configuration and endpoint registry. A removed node can miss the final configuration entry if it is offline at finalization; active voters reject its RequestVote and AppendEntries requests, and it must catch up from the active log before rejoining. Snapshot state includes the committed voter configuration and durable learner registry so InstallSnapshot restores membership metadata together with KV state. Learners replicate without voting and promotion is rejected until the learner reaches the leader's commit index. The local Unix-domain admin socket supports status and membership operations, protected by filesystem mode 0600 and same-effective-UID peer credentials; it is not a remote authenticated control plane. The local admin socket exposes `LIVE_SNAPSHOT <destination>` on the current leader. The runtime serializes proposals, commits a NOOP barrier, snapshots the exact applied index, installs that snapshot on every configured voter over mTLS, and atomically exports the encrypted snapshot plus membership metadata. The export is a logical Raft state image, not a copy of each node's logs or unrelated host files. The runtime remains experimental and has no formal safety proof.

## Raft transport and security boundary

Set `SHARDKV_REPLICA_TLS_CA`, `SHARDKV_REPLICA_TLS_CERT`, and `SHARDKV_REPLICA_TLS_KEY` on every Raft node to enable mTLS. Each node requires its own CA-signed certificate with URI SAN `spiffe://shardkv/raft/node/<node-id>`; the private key must be owned by the service user and have no group/other permissions. The three variables are all-or-none. If all are absent, plaintext peer transport remains enabled for local development compatibility unless `SHARDKV_RAFT_REQUIRE_TLS=1` is set. This flag makes the node refuse startup without complete mTLS credentials and should be set on every production node. Do not expose plaintext Raft ports to untrusted networks.

The Raft peer transport and legacy ReplicaLog transport use mTLS when configured; the legacy ReplicaLog transport is mandatory mTLS-only. The separate standalone client TCP listener has no client authentication or TLS. Storage encryption is configured independently. The local admin socket is a host-local trust boundary, not remote authorization. Deploy behind a trusted network boundary until those capabilities are implemented.

## Legacy replica transport authentication

The ReplicaLog TCP listener and sender require mutual TLS on every connection.
They reuse the node certificate configuration in
`SHARDKV_REPLICA_TLS_CA`, `SHARDKV_REPLICA_TLS_CERT`, and
`SHARDKV_REPLICA_TLS_KEY`. Set `SHARDKV_REPLICA_NODE_ID` to the local
certificate's node ID and `SHARDKV_REPLICA_PEER_ID` to the exact authorized
remote node ID. Certificates must chain to the configured CA and contain the
URI SAN `spiffe://shardkv/raft/node/<node-id>`. The sender verifies the
receiver's identity; the receiver verifies the sender's identity before it
parses or applies any frame. Missing credentials, untrusted certificates,
identity mismatches, and plaintext connections are rejected. There is no
plaintext fallback. In production mode, the replica listener additionally
requires `SHARDKV_WAL_KEYRING_FILE` so the ReplicaLog is encrypted at rest.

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
- In Raft mode, GET is leader-only and uses a current-term commit barrier plus fresh quorum confirmation before reading; it fails closed without leadership or quorum. Follower reads are not served.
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


## Distributed benchmark scope

`benchmarks/raft_cluster_benchmark.py` starts three independent Raft processes with separate data directories and ports, measures alternating quorum writes and linearizable reads, validates the health/readiness/metrics endpoints, and verifies a cluster-wide live snapshot barrier. It can also isolate one follower, verify majority writes and catch-up after healing, and kill the leader with SIGKILL before verifying failover. The failover phase waits for a replacement leader, commits a new value, and verifies the previously committed key/value set. It reports p50/p95/p99 client-operation latency but intentionally has no hard performance threshold: loopback CI timings are not representative of production networks or hardware. The harness is a repeatable correctness/performance smoke test, not a capacity benchmark.
