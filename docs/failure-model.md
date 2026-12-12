# Failure model and operational limits

## Covered by tests

- Raft persistent metadata starts at term zero, survives restart, enforces monotonic terms and one vote per term, and rejects truncated or checksum-corrupt state.
- Raft log entries are checksummed and survive restart; suffix replacement is atomically published.
- Raft snapshot envelopes persist the last-included index/term and opaque state with a checksum, size bound, monotonic metadata checks, and fsync/atomic-rename publication. Recovery rejects truncation and corruption.
- RequestVote rejects stale terms and stale candidate logs, grants at most one vote per term, and persists granted votes.
- AppendEntries validates previous-log index/term, rejects stale leaders, reconciles conflicting uncommitted suffixes, protects committed entries, and can apply its durable committed prefix to the Engine.
- RaftNode role transitions persist self-votes, require a majority before leader promotion, and step down on higher-term responses.
- The TCP Raft runtime elects a leader, replicates and commits a client write on a majority, commits with one follower unreachable, catches that follower up after endpoint restoration, and elects a replacement after the current leader is stopped. The Linux chaos job adds delay and packet loss, isolates one follower while the majority commits writes, heals the partition, verifies follower catch-up, and SIGKILLs the leader before checking failover.
- Raft mTLS tests validate CA trust, certificate validity and key matching, node identity URI SANs, mutual certificate presentation, and all six peer RPCs including snapshot transfer. A peer certificate whose identity does not match the RPC's claimed node ID is rejected.
- Gateway backend mTLS validates the CA chain and exactly one backend URI SAN against the routed node ID. Gateway backend and inbound client TLS, standalone server client TLS, and Raft client-listener and peer TLS contexts can be atomically reloaded on SIGHUP. Raft peer reload builds both client and server replacements before publishing either; accepted RPCs retain their original context, and invalid replacement credentials leave the previous contexts active.
- Gateway backend, client-facing server, and Raft peer TLS contexts can load PEM CRLs and enable full-chain CRL checking. A configured but missing or unreadable CRL fails startup/reload; CRLs are not fetched or refreshed automatically. `scripts/shardkv-rotate-certificates.sh` can generate node private keys/CSRs remotely, issue URI-SAN certificates with an operator-provided CA, distribute certificates/CA/CRL, and signal SIGHUP over SSH. A daily systemd timer runs renewal, replacing certificates with invalid node URI SANs or mismatched private keys as well as missing, revoked, untrusted, or near-expiry certificates; `scripts/shardkv-cert-expiry-metrics.sh` emits Prometheus textfile metrics and exits nonzero for missing, malformed, or near-expiry certificates and expired CRLs. CA revocation/CRL generation and secret custody remain responsibilities of the CA operator.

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

- The Raft server's optional loopback-only metrics listener exposes `/healthz`, `/readyz`, and Prometheus metrics for process uptime, leadership, term, commit index, last-applied index, apply lag, peer count, client request/error totals, and client request latency histograms. The three-node benchmark scrapes these endpoints on all local test nodes.

## Not guaranteed

- Stable/joint voter configurations, checksummed configuration log entries, durable configuration recovery, runtime quorum/endpoint synchronization, and a two-phase `change_configuration` API are implemented. Integration coverage exercises live three-to-two voter replacement, live non-voter bootstrap and promotion, surviving-node convergence, rejection of stale removed-node RequestVote/AppendEntries traffic after restart, and resumption of a committed joint configuration after the previous leader is unavailable. A removed node may not receive the final configuration entry while offline; active members still reject its traffic. The API requires prospective endpoints to be registered on every participating node. The Raft server exposes a local Unix-domain admin socket (`<data-dir>/raft-admin.sock`) protected by mode `0600` and same-effective-UID peer credentials. It supports status, learner registration/status/promotion, and joint-consensus voter removal. Peer endpoints must be in the startup registry. This is local host administration, not a remote authenticated control plane. Learner replication is available through the runtime API: a registered learner is replicated without voting, and promotion is rejected until its match index reaches the leader's commit index. Learner identity and endpoint are committed as checksummed configuration-log records, persisted on every replica, and included in snapshots. Followers recover the registry during replay; a replacement leader restores learner replication from the recovered endpoint map. Learners remain excluded from voting and commit quorums. Endpoint discovery remains operator-managed. There is no automated new-node bootstrap or endpoint discovery/gossip.
- Raft snapshots restore the state machine and committed voter configuration; log compaction preserves global indexes and the boundary term. A checksummed InstallSnapshot RPC transfers snapshots to lagging followers. Leaders automatically snapshot and compact after the configured retained-entry threshold (default 4,096). A follower installs state and membership before moving its log boundary, and startup repairs the log boundary if a crash interrupts installation.
- The TCP Raft runtime elects a leader, commits writes on a majority, transfers snapshots to a lagging follower, resumes AppendEntries after installation, and elects a replacement after leader failure. The live snapshot barrier commits a NOOP index, serializes new proposals, persists the exact state image, and installs it on every configured voter before exporting the bundle. CI tests successful export and rejection while a voter is partitioned across three processes on one Linux host; it is not a true multi-host test.
- Client requests sent to followers are rejected; there is no automatic leader redirect or discovery protocol. Leader GET requests first require a committed current-term no-op and then a fresh quorum confirmation before reading. The read fails closed without a majority.
- The older `shardkv-server` plus `LeaderOutbox` mode remains asynchronous single-writer replication. It uses mandatory mTLS with exact certificate node-ID validation and has no plaintext fallback. It does not provide Raft quorum semantics.
- Raft RPC supports optional mutual TLS. When configured, peers must present CA-trusted certificates and their URI SAN identity must match the node ID claimed by the RPC. If all TLS environment variables are unset, Raft peer transport remains plaintext for development compatibility unless `SHARDKV_RAFT_REQUIRE_TLS=1` is set; that flag rejects startup without credentials. Partial configuration fails closed. The standalone storage server reloads client TLS on SIGHUP. The Raft server reloads both client-listener and peer TLS on SIGHUP; failed replacement validation retains the previous contexts.
- No distributed transactions, multi-key atomicity, cross-shard ordering, online rebalancing, or dual-write membership handoff.
- Engine WAL and snapshots support `SHARDKV_WAL_KEYRING_FILE`, durable snapshot key IDs, a WAL key-ID sidecar, historical-key recovery, and snapshot-first WAL rotation. Keep old and new keys together until a restart verifies the new generation; do not retire historical keys early. ReplicaLog, Raft persistent stores, outbox, transfer metadata, and backups use separate encrypted formats/key dependencies. The backup CLI supports historical backup-key lookup through a private keyring directory; the cluster wrapper currently uses the explicit single-key CLI path.
- The live Raft backup path exports one authenticated snapshot image at a shared committed barrier and can bootstrap fresh voters from that image. The separate full-data-directory backup path remains offline and requires stopped nodes. The live snapshot path does not preserve per-node logs or host-level files.
- The CI chaos job is a single-host, three-process simulation. It exercises a longer mixed request workload under delay, packet loss, and packet reordering; blocks loopback traffic to/from and pauses one follower to avoid loopback-alias source-address leakage; verifies majority writes continue while live-snapshot export fails closed; resumes the follower and checks catch-up; then SIGKILLs the leader and verifies committed data after failover. It does not validate cross-host routing, asymmetric WAN partitions, or sustained production workload behaviour. Physical power-loss certification remains outstanding; SIGKILL and filesystem fault injection are not substitutes for cutting power to real storage hardware.

## Operating modes

- **Asynchronous mode:** `shardkv-server` with an optional follower endpoint uses the durable outbox. Designate one writer per partition and expect follower lag.
- **Experimental Raft mode:** run three or more `shardkv-raft-node` processes with identical static membership. SET/DELETE responses wait for a quorum commit. A two-node cluster cannot make progress after losing either node because it cannot form a majority.
- Do not run asynchronous outbox replication and Raft replication against the same data directory.

## Safe operating procedure

1. In asynchronous mode, use one designated writer per partition. In Raft mode, keep every node's endpoint registry current, bootstrap new nodes with the committed configuration, and use `change_configuration` rather than editing local membership files.
2. Keep the gateway and storage nodes on identical ring configuration.
3. Monitor pending outbox records and follower availability.
4. Back up node data directories before membership changes.
5. Stop all storage servers before running shardkv-rebalance.
6. Validate the new node configuration before restarting the gateway and servers.
7. In Raft mode, connect writes to the elected leader; follower writes are rejected. Do not manually change membership or reuse a node ID without a coordinated recovery plan.
