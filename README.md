# ShardKV-CPP

A compact C++20 learning project exploring storage-engine and distributed-systems fundamentals.

## Architecture

![ShardKV-CPP architecture diagram](docs/images/shardkv-architecture.svg)

The diagram shows the separate gateway / single-writer replication mode and Raft consensus mode, plus their durable storage and operational components. See [the detailed architecture and consistency notes](docs/architecture.md).

For reproducible local demonstrations and genuine terminal evidence, follow the [demo and screenshot guide](docs/demo-guide.md). Screenshots and benchmark results should be captured from an actual run; none are fabricated or implied by this diagram.

See the [release qualification status](docs/release-qualification-status.md) for the latest commit-specific CI evidence and the release gates that remain open.

Use the [production capacity and SLO qualification plan](docs/production-capacity-slo-validation.md) before making performance or production-readiness claims. The [independent security review plan](docs/independent-security-review-plan.md) defines the external review scope and merge gate.

The two infrastructure-only validation drills require independent hosts and physical power control. Their [evidence bundle format and validator](docs/infrastructure-evidence.md) help collect and review real results; CI validates the validator only, not those infrastructure claims.

## Implemented

- WAL-backed local key/value storage and ordered snapshots.
- Concurrent line-oriented TCP client server.
- Durable follower log with contiguous sequence numbers, CRC-32 checksums, bounded records, duplicate detection, and restart replay.
- Framed TCP replication transport with one request per connection.
- Leader-side durable ordered outbox with automatic sequence assignment, retry-safe acknowledgement checkpoints, and missing-sequence backfill.
- Consistent-hash key routing with configurable virtual nodes and a TCP gateway.
- Offline, restartable key migration when node membership changes.
- Checksummed snapshots with WAL boundaries, fsynced WAL writes, and crash recovery.
- Fixed-size TCP worker pools with bounded pending queues, receive timeouts, and SIGINT/SIGTERM shutdown handling.
- Integration checks that storage, gateway, and replica processes exit cleanly after SIGTERM.
- Concurrent mixed-workload benchmark with throughput and p50/p95/p99 latency output.
- Durable, checksummed Raft snapshots with state-machine export/restore, SKL2 log compaction, and automatic leader-side snapshot scheduling (default threshold: 4,096 retained entries). Lagging followers receive snapshots through bounded 1 MiB chunks over Begin/Chunk/Finish RPCs; each acknowledged offset is fsynced and resumes after receiver restart, with whole-snapshot CRC verification before installation. Snapshot state is capped at 256 MiB.
- A Raft runtime with randomized elections, bounded RequestVote/AppendEntries TCP RPCs, log catch-up, quorum commit, and a quorum-gated client write path. Voter configurations use stable/joint phases, checksummed committed log entries, durable recovery, and snapshot-carried membership. The C++ runtime API can commit joint then stable membership changes after prospective endpoints are registered. A leader can register non-voting learners through committed, checksummed Raft configuration entries. Learner IDs and endpoints are persisted on every replica and included in snapshots, so a replacement leader restores learner replication after failover or restart. Learners never count toward election or commit quorums.
- Automated tests for local persistence, replica replay, TCP replication, Raft elections, quorum writes, live voter addition/removal, non-voter bootstrap, removed-node isolation after restart, joint-configuration recovery after leader failover, snapshot membership recovery, gateway routing, and offline migration.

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

## Client API security boundary

The standalone server and gateway support native client mTLS. Configure `SHARDKV_CLIENT_TLS_CA`, `SHARDKV_CLIENT_TLS_CERT`, and `SHARDKV_CLIENT_TLS_KEY` on each listener. Set `SHARDKV_CLIENT_REQUIRE_MTLS=1` to fail startup unless all credentials are present. Client certificates must chain to the configured CA and contain exactly one ShardKV client URI SAN: `spiffe://shardkv/client/<role>/<client-id>`, where role is `reader`, `writer`, or `admin`. The server verifies the chain during the TLS handshake and rejects missing, malformed, duplicate, unknown-role, or unsupported-identity SANs. Protect the server private key as a mode-0600 file owned by the service user.

Authorization is enforced after authentication: `reader` may run `PING`, `GET`, and `INFO`; `writer` additionally may run `SET` and `DELETE`; `admin` may run all commands, including `FLUSH`. Authorization is checked by both the gateway and standalone server. The gateway terminates client mTLS and forwards only authorized commands to its configured backend nodes.

For local development only, when no client TLS variables are configured and `SHARDKV_CLIENT_REQUIRE_MTLS` is unset or `0`, the legacy plaintext mode remains available and listeners bind to IPv4 loopback. Any partial TLS configuration fails startup. Do not expose plaintext mode or backend/replica listeners on untrusted networks. Replica transport remains a separate internal protocol and is not protected by client mTLS.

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

## Encrypted engine WAL

The local Engine WAL can be encrypted with AES-256-GCM. Set `SHARDKV_WAL_KEY_FILE` to a separate key file before starting each process that opens the engine:

```bash
umask 077
# Create exactly 32 random bytes using a cryptographically secure generator.
openssl rand 32 > ./wal-encryption.key
chmod 600 ./wal-encryption.key
export SHARDKV_WAL_KEY_FILE="$PWD/wal-encryption.key"
```

The key must be a regular 32-byte file owned by the process user, with no group/other permissions and exactly one hard link. ShardKV opens it without following symlinks. Keep it outside the data directory and back it up separately. Losing the key makes the encrypted WAL unreadable.

Encrypted WAL files use a versioned header authenticated with AES-256-GCM and independently authenticated frames. Each frame uses a fresh 128-bit nonce from the operating system CSPRNG and a monotonic sequence number. A separately authenticated frame header protects the length, sequence, and nonce before recovery decides whether a final frame is incomplete; AES-GCM then authenticates the ciphertext and the same header as additional data. Recovery rejects duplicate, missing, or reordered frame sequences and never treats a complete frame with an invalid header or GCM tag as a torn tail. Every append is fsynced before the Engine publishes the update in memory. Recovery truncates only an incomplete final frame and fsyncs that repair. A complete frame with a bad tag, invalid length, or invalid record is rejected without truncating the log. An encrypted WAL never falls back to plaintext when its key is missing or incorrect.

When encryption is not configured, the legacy plaintext WAL reader remains available. Enabling encryption against a non-empty legacy plaintext WAL fails closed and requires an explicit offline migration; no implicit in-place conversion is attempted. Engine WAL and snapshots support AES-256-GCM encryption, durable key IDs, historical-key recovery, and crash-safe snapshot-first rotation through `SHARDKV_WAL_KEYRING_FILE`. Raft logs, metadata, ReplicaLog, outbox records, and backup payloads use separate encrypted formats and key-management paths.


## ReplicaLog key IDs and key rotation

ReplicaLog encryption uses the same AES-256-GCM primitive as the storage encryption helpers, but has its own versioned record format. Existing single-key deployments remain supported through `SHARDKV_WAL_KEY_FILE`. New encrypted ReplicaLog writes use `SKR3` frames with a durable key ID authenticated as part of the per-record key derivation context. Existing encrypted `SKR2` records are still readable: recovery automatically tries the configured keys because the old format did not store a key ID. Plaintext `SKR1` logs remain readable only when encryption is disabled; enabling encryption against a plaintext log still fails closed.

For ReplicaLog key rotation, configure a private keyring file with one active key and one or more historical keys. Each key value is exactly 32 bytes represented as 64 hexadecimal characters:

```text
active=key-2026-12
key-2026-11=<64 hexadecimal characters for the previous 32-byte key>
key-2026-12=<64 hexadecimal characters for the active 32-byte key>
```

Protect the keyring with mode `0600`, ownership by the ShardKV service user, and store it outside the data directory. Configure:

```bash
export SHARDKV_WAL_KEYRING_FILE=/etc/shardkv/replica-keyring
```

An optional `SHARDKV_WAL_ACTIVE_KEY_ID` overrides the `active=` line and must name an entry in the keyring. The active key encrypts new records; recovery selects historical keys by the authenticated ID in each `SKR3` record. For old `SKR2` records, recovery attempts the configured keys until GCM authentication succeeds. Keep every historical key until all records encrypted with it have been migrated or retired. Removing a still-needed key causes recovery to fail closed. The keyring supports up to 32 keys and key IDs containing 1–64 ASCII letters, digits, dots, underscores, or hyphens.

When using the legacy single-key file, ReplicaLog assigns the stable ID `legacy`. This preserves compatibility with prior `SKR2` files while new appends move to `SKR3`. The keyring is specific to ReplicaLog; other storage components that use `SHARDKV_WAL_KEY_FILE` continue to read that single-key setting independently. Back up the keyring securely and test restoration before retiring any key.

## Durable leader outbox

The `LeaderOutbox` assigns contiguous sequence numbers and appends records to a local log before attempting delivery. Call `replicate_pending(endpoint)` to deliver unacknowledged records in order. If a follower applied a record but its response was lost, retrying the same sequence is safe: the follower returns `DUPLICATE`. Reusing a sequence with different contents is rejected as a conflict. A `GAP` response pauses delivery without advancing the acknowledgement checkpoint. Outbox records and acknowledgement checkpoints are fsynced before progress is reported. Call `LeaderOutbox::compact()` to discard the acknowledged prefix. Compaction writes a versioned log with a sequence base to a temporary file, fsyncs it, atomically replaces the log, and fsyncs the containing directory. Recovery supports both the original un-compacted log and the compacted format. A compacted log is rejected if its acknowledgement checkpoint is missing, stale, or ahead of the retained records.

The ordinary client server can enable this path by supplying a follower host and port:

```bash
./build/shardkv-replica-node ./follower-data 7101
./build/shardkv-server ./leader-data 7000 127.0.0.1 7101
```

With the optional follower endpoint configured, SET/DELETE append to the leader outbox, update the local engine, and are delivered by a managed background retry worker. On startup, the leader reconciles each key's latest outbox state into its local engine before starting delivery. Replication is asynchronous: a successful client response confirms the local write path, not follower acknowledgement. Writes continue locally while the follower is unavailable, and pending records retry when connectivity returns.

The outbox log and acknowledgement checkpoint are fsynced before their progress is reported. Compaction is explicit and only removes records already acknowledged by the follower. This path does not provide leader election, quorum acknowledgements, or consensus.


### Raft peer transport security

Raft peer RPCs support mutual TLS (mTLS). Configure all three variables on **every node** before starting the process:

```bash
export SHARDKV_RAFT_TLS_CA=/secure/path/cluster-ca.pem
export SHARDKV_RAFT_TLS_CERT=/secure/path/node-n1-chain.pem
export SHARDKV_RAFT_TLS_KEY=/secure/path/node-n1-key.pem
export SHARDKV_RAFT_TLS_CRL=/secure/path/raft-revocations.pem
export SHARDKV_RAFT_REQUIRE_TLS=1
chmod 600 "$SHARDKV_RAFT_TLS_KEY"
```

Use a distinct certificate and private key for each node. Each certificate must chain to the configured CA and contain exactly the node identity URI SAN `spiffe://shardkv/raft/node/<node-id>`; the node ID in the SAN must match the process ID. Certificates must be valid for both client and server authentication. Private keys must be owned by the process user and inaccessible to group/others. Set the corresponding node-specific certificate/key paths on each process, while using the same trusted CA.

If all three TLS variables are unset, the node falls back to plaintext Raft transport for development compatibility unless `SHARDKV_RAFT_REQUIRE_TLS=1` is set. That flag makes startup fail closed when peer TLS credentials are missing. Set it on every production node. Production mode also requires `SHARDKV_RAFT_TLS_CRL` and enables full-chain revocation checking. A partial or empty TLS configuration always fails startup; it does not silently downgrade. **Do not use plaintext mode on an untrusted network.** The Raft client listener supports role-based client mTLS; set `SHARDKV_CLIENT_REQUIRE_MTLS=1` to reject missing client credentials. Production mode requires client mTLS, Raft peer mTLS, encrypted storage, and configured client-certificate CRLs. Gateway backend mTLS is mandatory. These controls do not secure the host or replace OS isolation, key custody, monitoring, and tested recovery procedures.

## Offline Raft node backup and restore

The \`shardkv-backup\` utility copies a **stopped node's complete data directory** into a new backup directory. Every regular payload file is encrypted independently with **AES-256-GCM** using a fresh cryptographically random 96-bit nonce and the relative file path as authenticated additional data. The encrypted envelope stores a version marker, nonce, ciphertext, and 128-bit authentication tag. A SHA-256 inventory manifest (\`MANIFEST.sha256\`, format \`SHARDKV-BACKUP-3\`) covers the encrypted bytes and is detached-signed with Ed25519 (\`MANIFEST.sig\`). Verification checks the Ed25519 signature, inventory hashes, and every GCM authentication tag before restore can publish data.

Verification now pins the signed manifest bytes once, rejects symlinked metadata, and uses those exact parsed entries throughout restore. Each encrypted payload is opened without following symlinks; its SHA-256 is computed over the exact bytes consumed by AES-GCM, closing the verify/restore time-of-check-to-time-of-use gap. Restored files are created exclusively with mode 0600 inside a private staging directory.

New backups use manifest format `SHARDKV-BACKUP-4`. The signed manifest header contains a non-secret key ID, calculated as SHA-256 of the raw 32-byte encryption key. Restore can use this ID to select one exact key from a local keyring.

Create a keyring directory owned by the backup operator with mode `0700`. Store each key as `<sha256-key-id>.key`; each key file must remain mode `0600`, have one hard link, and be owned by the process user. Keep old keys until all backups encrypted with them expire.

```bash
umask 077
mkdir -m 700 ./backup-keyring
# Store each raw key as ./backup-keyring/<sha256-key-id>.key
./build/shardkv-backup verify ./backups/raft-n1 --trusted-key ./backup-trusted-public.pem --keyring ./backup-keyring
./build/shardkv-backup restore ./backups/raft-n1 ./raft-n1-restored --trusted-key ./backup-trusted-public.pem --keyring ./backup-keyring
```

The tool verifies the Ed25519 signature before trusting the key ID. It loads only the exact matching key file; it never tries every key. Missing or insecure key files fail closed. Existing `SHARDKV-BACKUP-3` backups remain compatible through the explicit `--encryption-key` option. Since v3 has no key ID, automatic selection is unavailable for those archives.

The 32-byte encryption key is a separate raw key file. It must be a regular file owned by the effective process user, have no group/other permissions (normally mode 0600), contain exactly 32 bytes, and have one hard link. The utility opens it without following symlinks and rejects insecure key files. Keep this key separate from both the backup directory and the Ed25519 signing key. Do not place either secret in source control, logs, or the backup itself. Use a secret manager or tightly restricted host file in deployments. Back up the encryption key securely: losing it makes encrypted backups unrecoverable. There is no key derivation, escrow, recovery phrase, or server-side recovery path in this format.

**Safe encryption-key rollover (manual, backup-preserving):**
1. Generate a new independent 32-byte key in the approved secret manager or secure key-generation host. Do not overwrite the old key file.
2. Verify that the new key is retrievable by the designated recovery operators, and create a protected offline escrow copy before using it.
3. Start creating new backups with the new key. New `SHARDKV-BACKUP-4` manifests embed a signed, non-secret key ID; the keyring mode selects the matching key automatically. Keep the backup-to-key inventory as an additional recovery record.
4. Verify each new backup with its new key and trusted signing public key. Perform a test restore to an isolated, fresh data directory.
5. Keep the old encryption key available, separately escrowed, and access-controlled for as long as any retained backup was encrypted with it. Older v4 backups are selected automatically from the keyring; v3 backups remain compatible through the explicit `--encryption-key` option because their manifests contain no key ID.
6. Retire and destroy the old key only after every backup that depends on it has expired under retention policy, or has been successfully re-created and independently restore-tested under the replacement key. Merely creating a new backup does not re-encrypt or migrate old backup archives.

**Signing-key rollover is separate:** sign new backups with the replacement Ed25519 private key, distribute its public key to restore operators, and retain old trusted public keys for as long as old signed backups must be restored. The private signing key is needed to create/sign backups; restoring an existing backup requires its matching trusted public key, not the old private key.

**Recovery after key loss:** if the only copy of an encryption key is lost, the affected backups are cryptographically unrecoverable. Restore the key from the independent escrow/secret-manager replica and verify its identity through your key inventory before attempting restore. Maintain at least two independently protected recovery copies, with separate access controls and periodic retrieval drills. If no valid copy remains, recover from another backup whose encryption key is available, or from the live cluster; do not attempt to bypass GCM authentication. A missing or incorrect key must fail closed and must never publish a partial restore.

Create operations still receive the active encryption key explicitly. Verify and restore can receive either `--encryption-key` for a single key or `--keyring` for automatic selection from a signed v4 manifest. A v3 manifest has no key ID and therefore requires the explicit key option. The keyring is a local directory of encryption keys, not a signing-key trust store; the trusted Ed25519 public key remains supplied separately.

The full data-directory backup workflow remains offline: stop every Raft process before backing up each node directory. For an online logical cluster image at one committed Raft index, use the live snapshot procedure below. Store signed backups off-host and restore only into fresh data directories. Ed25519 authenticates the manifest and inventory; AES-GCM provides payload confidentiality and tamper detection. Neither protects against compromise of the host, encryption key, signing private key, or trusted public-key distribution. Unsigned/plaintext legacy backup images are intentionally rejected by this format.

\`\`\`bash
openssl genpkey -algorithm ED25519 -out ./backup-signing-key.pem
openssl pkey -in ./backup-signing-key.pem -pubout -out ./backup-trusted-public.pem
chmod 600 ./backup-signing-key.pem
umask 077
openssl rand 32 > ./backup-encryption.key
chmod 600 ./backup-encryption.key

./build/shardkv-backup create ./raft-n1 ./backups/raft-n1 --signing-key ./backup-signing-key.pem --encryption-key ./backup-encryption.key
./build/shardkv-backup verify ./backups/raft-n1 --trusted-key ./backup-trusted-public.pem --encryption-key ./backup-encryption.key
./build/shardkv-backup restore ./backups/raft-n1 ./raft-n1-restored --trusted-key ./backup-trusted-public.pem --encryption-key ./backup-encryption.key
\`\`\`

## Raft cluster (experimental)

Build includes `shardkv-raft-node`, which combines a Raft RPC listener and a client TCP listener. Each node needs a unique ID, data directory, client port, Raft port, and a peer endpoint registry. Peer arguments use `peer-id@host:raft-port`. The registry may include prospective voters; active voters are recovered from the durable committed configuration. On multi-interface hosts, set `SHARDKV_RAFT_BIND_ADDRESS` to the node's IPv4 address to bind the peer listener and source outbound peer RPCs from that address; `SHARDKV_CLIENT_BIND_ADDRESS` independently selects the client-listener address. If unset, the existing default bind behavior is retained.

Run each command in a separate terminal:

```bash
./build/shardkv-raft-node n1 ./raft-n1 7001 7101 n2@127.0.0.1:7102 n3@127.0.0.1:7103
./build/shardkv-raft-node n2 ./raft-n2 7002 7102 n1@127.0.0.1:7101 n3@127.0.0.1:7103
./build/shardkv-raft-node n3 ./raft-n3 7003 7103 n1@127.0.0.1:7101 n2@127.0.0.1:7102
```

Connect clients to the elected leader's client port, for example `nc 127.0.0.1 7001`. `SET` and `DELETE` return success only after quorum commit and local application. Writes and reads sent to followers return a leader hint; clients must discover the current leader and reconnect. Leader `GET` uses a current-term commit barrier and fresh quorum confirmation before reading, and fails closed if leadership or quorum is lost. `INFO` reports role, term, commit index, and last-applied index. Integration tests exercise three-node election, quorum writes, replacement-leader writes after stopping the original leader, joint-consensus membership changes, durable learner catch-up, snapshot transfer, and restart/fault-injection paths.

Membership administration is available through a local Unix-domain socket at `<data-dir>/raft-admin.sock` (mode `0600`, same-effective-UID peer credential check; it is not exposed on the TCP client or Raft ports). Use `shardkv-raft-admin <data-dir> STATUS` or `shardkv-raft-admin <data-dir> ADD_LEARNER <peer-id>`, `LEARNER_STATUS <peer-id>`, `PROMOTE <peer-id>`, or `REMOVE <peer-id>` to issue one local command. `STATUS` reports the node role, current leader ID, term, commit index, last-applied index, apply lag, peer count, and committed member count; use it to identify a node whose committed entries are not yet applied. The peer ID must already exist in that node's startup endpoint registry. Run mutations on the current leader. `ADD_LEARNER` commits the learner ID and endpoint through the Raft log; every replica durably applies the registry. `LEARNER_STATUS` works after restart without re-supplying the learner endpoint. Wait until `learner_match_index` reaches `commit_index`, then issue `PROMOTE`. `REMOVE` commits a joint-consensus removal. The socket is local administrative access, not remote authentication; protect the host and data directory. Learner registrations survive leadership changes, process restarts, and snapshot compaction. The endpoint is part of replicated configuration state. Register prospective voter endpoints on every participating node before starting a transition. The API commits a joint configuration, waits for its joint quorum, then commits the stable successor. If the process stops while joint consensus is active, retry the same target configuration on the current leader after restart. A removed node may miss the final configuration entry if it is unavailable during finalization; active voters reject its RequestVote and AppendEntries traffic, and it must catch up from the active log before it can rejoin. New nodes must be bootstrapped with the current committed configuration and the cluster's endpoint registry. Use `register_learner`, monitor `learner_match_index`, and call `promote_learner`; promotion is rejected until the learner has replicated the leader's commit index. Learners do not participate in election or commit quorums. This remains experimental. Raft peer TCP traffic is protected by optional mTLS when configured; if TLS is unset, peer traffic is plaintext. The separate client TCP listener supports mutual TLS and role-based client authorization when `SHARDKV_CLIENT_REQUIRE_MTLS=1` is configured; production mode requires this setting. The CI network-chaos job uses isolated per-node loopback addresses to exercise sustained mixed requests, delay, packet loss, packet reordering, follower isolation, live-snapshot fail-closed behavior, and SIGKILL leader recovery. It remains a single-host multi-process test. Use the [multi-host chaos validation runbook](docs/multi-host-chaos-validation.md) on independent hosts before claiming cross-host resilience, and the [physical power-loss drill](docs/power-loss-validation.md) before making hardware durability claims. Snapshot state carries the committed voter configuration and is limited to 256 MiB.

## Live Raft snapshot backup and restore

The current leader can create one logical snapshot at a shared committed index.
The operation serializes new proposals, commits a NOOP barrier, snapshots the
state machine at that exact index, and installs the same snapshot on every
configured voter using peer mTLS. It fails if any voter cannot install it.
Configure encrypted Raft snapshot storage with the same storage key on every
node before running this operation.

Create a signed and encrypted live backup on the leader host:

```bash
bash scripts/shardkv-live-cluster-backup.sh \
  /srv/shardkv/node-a \
  /secure/staging/cluster-snapshot \
  /backups/cluster-snapshot \
  ./build/shardkv-raft-admin ./build/shardkv-backup \
  /secure/backup-signing-private.pem /secure/backup-encryption.key
```

To restore, first verify and decrypt the backup into a private staging
directory:

```bash
./build/shardkv-backup restore /backups/cluster-snapshot /secure/staging/restored-bundle \
  --trusted-key /secure/backup-trusted-public.pem \
  --encryption-key /secure/backup-encryption.key
```

Prepare a CSV containing every snapshot voter and learner:
`node-id,ssh-target,empty-data-directory`. Stop every target service and
ensure each target directory is empty. Then install the snapshot:

```bash
bash scripts/shardkv-install-live-snapshot.sh \
  /secure/staging/restored-bundle nodes.csv shardkv-raft-node.service
```

Provision the same Raft storage key/keyring and each node's TLS identity before
starting the restored nodes. This is a logical state snapshot: it preserves KV
data and committed membership at one index, not historical Raft logs,
certificates, host configuration, or OS state. The restore helper refuses
running services and non-empty data directories.

## Health, readiness, and Prometheus metrics

Set `SHARDKV_METRICS_PORT=9108` on a Raft node to enable a loopback-only HTTP
listener. It exposes `/healthz`, `/readyz`, and `/metrics`. Readiness requires
a known leader and zero committed apply lag. Metrics include process uptime,
term, leader status, commit index, last-applied index, apply lag, peer count,
client request/error counters, and cumulative request-latency histogram buckets.

```bash
curl http://127.0.0.1:9108/healthz
curl http://127.0.0.1:9108/readyz
curl http://127.0.0.1:9108/metrics
```

The metrics listener intentionally binds only to loopback. Use an authenticated
local collector or reverse proxy if metrics must be scraped remotely. Sample
Prometheus scraping and alert rules are in [the observability guide](docs/observability.md)
and the `observability/` directory.

## Certificate rotation and expiry monitoring

The certificate rotation helper generates each node's private key and CSR on
that node, signs the CSR with the supplied CA, distributes the new certificate,
CA bundle, and current CRL over SSH, then sends SIGHUP to the systemd service.
The CA private key stays on the issuer host. Supply a CSV with
`node-id,ssh-target,certificate-directory`:

```bash
bash scripts/shardkv-rotate-certificates.sh nodes.csv /secure/ca.crt \
  /secure/ca.key /secure/current-crl.pem shardkv-raft-node.service 90 30
```

The service environment must point to `node.crt`, `node.key`, `ca.crt`,
and `crl.pem` in each certificate directory. CRL issuance and revocation
remain controlled by the CA operator; distribute a newly issued CRL before
revoking certificates needed by still-running nodes.

For unattended renewal, install the scripts under `/usr/local/libexec` and
the supplied units under `/etc/systemd/system`. Create
`/etc/shardkv/cert-rotation.env` with `NODES_CSV`, `CA_CERT`, `CA_KEY`,
`CRL_FILE`, `SERVICE_UNIT`, `VALIDITY_DAYS=90`, and
`RENEW_BEFORE_DAYS=30`. The daily timer renews only certificates that are
missing, untrusted, revoked, carrying the wrong node URI SAN, paired with a mismatched private key, or inside the renewal window. It also distributes
changed CA/CRL files and signals SIGHUP when trust material changes. The issuer
host needs pinned SSH host keys and a restricted SSH identity for each node.

Create `/etc/shardkv/cert-monitor.env` with the CA, certificate, CRL, warning
window, and `SHARDKV_TLS_METRICS_FILE` variables shown below. The five-minute
timer refreshes a Prometheus textfile collector metric. Protect both
EnvironmentFiles and the CA private key as root-only files.

```bash
install -m 755 scripts/shardkv-rotate-certificates.sh /usr/local/libexec/
install -m 755 scripts/shardkv-cert-expiry-metrics.sh /usr/local/libexec/
install -m 644 systemd/shardkv-cert-rotation.{service,timer} /etc/systemd/system/
install -m 644 systemd/shardkv-cert-expiry-metrics.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now shardkv-cert-rotation.timer shardkv-cert-expiry-metrics.timer
```

The CA operator still controls when a CRL is issued and when a certificate is
revoked. Keep the CA signing key off the ShardKV nodes and restrict the issuer
host's access to it.

For expiry monitoring, set the relevant certificate and CRL environment
variables and run:

```bash
SHARDKV_CERT_WARN_DAYS=30 \
SHARDKV_RAFT_TLS_CA=/etc/shardkv/ca.crt \
SHARDKV_RAFT_TLS_CERT=/etc/shardkv/node.crt \
SHARDKV_RAFT_TLS_CRL=/etc/shardkv/crl.pem \
SHARDKV_TLS_METRICS_FILE=/var/lib/node_exporter/textfile_collector/shardkv_tls.prom \
bash scripts/shardkv-cert-expiry-metrics.sh
```

The script emits Prometheus textfile metrics and exits nonzero for invalid,
missing, expired, or near-expiry configured credentials. It can write an
atomic textfile collector target through `SHARDKV_TLS_METRICS_FILE`.

## Consistent-hash routing and gateway

The `shardkv::routing::Partitioner` builds a consistent-hash ring with configurable virtual nodes (128 by default). Node IDs must be unique. Every process must use the same node IDs and virtual-node count to produce the same ownership mapping.

Create a node list with one `id,host,port` row per storage server:

```text
node-a,127.0.0.1,7001
node-b,127.0.0.1,7002
node-c,127.0.0.1,7003
```

Start the gateway only after provisioning its backend mTLS identity and the matching backend certificates:

```bash
export SHARDKV_GATEWAY_BACKEND_TLS_CA=/secure/pki/shardkv-ca.crt
export SHARDKV_GATEWAY_BACKEND_TLS_CERT=/secure/pki/gateway-client.crt
export SHARDKV_GATEWAY_BACKEND_TLS_KEY=/secure/pki/gateway-client.key
# Optional but recommended: PEM CRL issued by the same CA.
export SHARDKV_GATEWAY_BACKEND_TLS_CRL=/secure/pki/backend-revocations.pem
chmod 600 "$SHARDKV_GATEWAY_BACKEND_TLS_KEY"
./build/shardkv-gateway ./nodes.csv 7000
nc 127.0.0.1 7000
```

Backend certificates must be signed by the configured CA and contain exactly one URI SAN of the form `spiffe://shardkv/backend/<node-id>`, where `<node-id>` exactly matches the ID in `nodes.csv`. The gateway presents its client certificate during every backend handshake; configure it with a client-auth certificate accepted by each backend. The gateway verifies the CA chain and exact backend URI SAN before sending a command. When `SHARDKV_GATEWAY_BACKEND_TLS_CRL` is set, the gateway loads that PEM CRL and enables full-chain CRL checking; a missing, unreadable, or invalid CRL fails startup. Keep the CRL current and rotate it atomically before restarting/reloading gateway instances. Backends can apply the same policy to gateway/client certificates by setting `SHARDKV_CLIENT_TLS_CRL` alongside their client TLS credentials. Backend TLS uses TLS 1.2 or newer. Missing or partial gateway credentials, untrusted or expired certificates, absent/duplicate/wrong backend identities, handshake failures, and plaintext-only backends fail closed. There is no backend plaintext fallback. The gateway's client-facing listener may still use its separate client TLS configuration; without it, that listener is loopback-only. Send `SIGHUP` after atomically replacing the relevant certificate/key, trust bundle, or CRL files. The gateway reloads backend and inbound client TLS; standalone storage-server TLS reloads inbound client credentials; the Raft server reloads both client-listener and peer TLS credentials. Each reload validates replacement material before swapping contexts. Existing sessions retain their original contexts, and invalid replacements leave the prior contexts active. Files are not watched automatically; the operator must publish complete files and send `SIGHUP`.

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

### Engine storage keyring and rotation

Engine WAL and snapshots accept the shared private storage keyring through
`SHARDKV_WAL_KEYRING_FILE`. The file is owned by the service user, mode
`0600` or stricter, and contains one active ID plus one or more 32-byte
hexadecimal keys:

```text
active=engine-2026-12
engine-2026-11=<64 hexadecimal characters>
engine-2026-12=<64 hexadecimal characters>
```

New Engine snapshots use authenticated key-ID envelopes; the WAL stores its
selected key ID in the durable `wal.log.keyid` sidecar and authenticates the
actual key against the WAL header. Recovery prefers that ID and falls back
across configured historical keys only when needed. Legacy single-key
`SHARDKV_WAL_KEY_FILE` data remains readable.

When migrating from `SHARDKV_WAL_KEY_FILE` to a keyring, first add the old raw
32-byte key as `legacy=<64 hexadecimal characters>` in the keyring. Set the
new key as `active`, retain `legacy`, and restart. Do not switch to a keyring
that omits `legacy`, or the existing WAL/snapshot cannot be recovered.

To rotate an Engine, stop writes or use the Engine API's
`rotate_encryption_key()`. Add the new key while retaining every old key,
set `active` to the new ID, and restart the service. Startup detects old-key
snapshots/WALs and completes snapshot-first WAL rotation. Keep all historical
keys until the node has restarted successfully and the WAL sidecar reports the
new active ID. Then remove retired keys and restart once more to verify the
node can recover with only the new key. If rotation is interrupted after the
new snapshot is published, recovery uses the retained old key for the old WAL
and safely completes the WAL reset. Never remove an old key before this
verification.

## Design documentation

- [Offline cluster backup and disaster recovery](docs/disaster-recovery.md)

- [Architecture and consistency model](docs/architecture.md)
- [Failure model and operational limits](docs/failure-model.md)
- [Multi-host chaos validation](docs/multi-host-chaos-validation.md)
- [Physical power-loss validation](docs/power-loss-validation.md)

## Scope and limitations

This is an educational system, not a production database. The experimental Raft runtime implements quorum-committed writes, stable/joint voter configurations, durable learner registration and catch-up, snapshots, and mTLS peer authentication when configured. The Raft client listener also supports mTLS identities and role-based command authorization. The legacy outbox path remains asynchronous. Development mode can retain plaintext compatibility; production mode fails closed unless the required TLS, CRL, and storage-encryption settings are present. Engine WAL/snapshots support key-ID rotation; Raft, ReplicaLog, outbox, and backup data have separate encrypted formats and key dependencies. The local Unix admin socket is restricted to mode 0600 and same-effective-UID peers, but is not a remote control plane. Endpoint discovery remains operator-managed. There is no distributed transaction support, online shard rebalancing, or remote authenticated administration. The Raft live-snapshot path provides an online logical state image at one committed barrier; it is distinct from the offline full-data-directory backup path. The system remains experimental and has not received production or physical power-loss certification.

## Remaining engineering work

The following are the highest-value gaps; the project remains educational and experimental:

1. **Operationalize Engine key lifecycle:** Engine WAL/snapshot key IDs, multi-key recovery, and crash-safe snapshot-first rotation are implemented. Continue scheduled rotation drills, cross-version migration tests, and old-key retirement verification on real deployments.
2. **Complete cluster disaster recovery:** the live Raft snapshot coordinator commits a NOOP barrier, installs the same snapshot on every configured voter, and exports a signed/encrypted logical image. The full data-directory backup path remains offline. Multi-host restore drills, backup retention automation, and repeated recovery exercises on independent hosts remain outstanding.
3. **Operate certificate lifecycle:** the SSH rotation script and daily systemd timer automate node key/CSR generation, CA signing, certificate/CA/CRL distribution, and SIGHUP reload. The five-minute expiry monitor emits Prometheus textfile metrics. CA protection, CRL issuance/revocation policy, host access, and successful renewal drills remain operator responsibilities.
4. **Improve operations:** Raft exposes loopback-only `/healthz`, `/readyz`, and Prometheus metrics for leadership, term, commit/apply progress, peer count, process uptime, client request/error totals, and client request latency histograms. External scraping requires an authenticated local collector or proxy. Structured event logging, alert rules, and production SLO dashboards remain outstanding.
5. **Expand distributed verification:** CI now runs a longer three-process loopback workload under delay, packet loss, and reordering; it blocks loopback traffic to/from and pauses one follower, checks live-snapshot export fails closed, resumes and verifies catch-up, then SIGKILLs the leader and checks failover. This still does not test real multi-host routing, asymmetric WAN faults, or host/network diversity.
6. **Measure realistic performance:** run sustained mixed workloads, follower lag, snapshot transfer, and recovery on independent physical/virtual hosts. Loopback benchmarks are regression tests, not production capacity measurements.

For a short delivery window, prioritize documentation/configuration hardening and repeatable CI. Do not attempt to label the system production-ready without the security, backup, and operational gaps above.
 
## Optional benchmark

Build with `-DSHARDKV_BUILD_BENCHMARKS=ON`, then run:

```bash
./build/shardkv-benchmark 50000
```

The benchmark runs a configurable concurrent 80% GET / 20% PUT workload against a single local engine. It reports throughput and p50/p95/p99 operation latency, including fsynced WAL writes and a final snapshot. Example: `./build/shardkv-benchmark 100000 4`. This is a single-process local baseline, not a distributed benchmark or a comparative performance claim. Record compiler, build type, CPU, storage device, and run count when publishing results.

## License

MIT. See [LICENSE](LICENSE).


## Three-node Raft benchmark

The CI workflow also runs a loopback benchmark against three real Raft node processes. It records per-operation latency percentiles for alternating quorum writes and linearizable reads, then terminates the elected leader and verifies that the remaining quorum elects a replacement, accepts a new write, and retains the previously committed values:

```bash
python3 benchmarks/raft_cluster_benchmark.py --binary ./build/shardkv-raft-node --operations 100 --failover
```

This is a correctness-oriented local-cluster benchmark, not a production capacity claim. Results depend on the host and loopback environment; the CI job deliberately does not enforce timing thresholds.


### Raft client listener mTLS

The Raft node's client-facing TCP listener supports mutual TLS and the
existing ShardKV client certificate roles. Configure
`SHARDKV_CLIENT_TLS_CA`, `SHARDKV_CLIENT_TLS_CERT`, and
`SHARDKV_CLIENT_TLS_KEY` on each node. Set `SHARDKV_CLIENT_REQUIRE_MTLS=1`
to make missing credentials a startup error. Set `SHARDKV_CLIENT_TLS_CRL` to a PEM CRL to enable full-chain client-certificate revocation checks. Set `SHARDKV_RAFT_TLS_CRL` to a PEM CRL to enable full-chain Raft peer-certificate revocation checks; the process fails startup if the configured CRL cannot be loaded. The standalone storage server and Raft node reload client TLS credentials and CRLs on `SIGHUP`. The Raft node also reloads peer TLS credentials, trust roots, and CRLs. Atomically publish the complete replacement files first, then signal each process; a failed validation retains the previous context. Client certificates must contain
one supported URI SAN: `spiffe://shardkv/client/reader/<client-id>`,
`spiffe://shardkv/client/writer/<client-id>`, or
`spiffe://shardkv/client/admin/<client-id>`. Readers may issue GET, INFO,
and PING; writers additionally may issue SET and DELETE; admins additionally
may issue FLUSH. Unknown commands and roles are denied. Without TLS
credentials, the Raft client listener binds only to loopback. With TLS
configured, it may bind externally. Failed TLS handshakes never fall back
to plaintext.


## Production-mode fail-closed gate

Set `SHARDKV_PRODUCTION_MODE=1` to prevent binaries with known critical
security gaps from starting as production services. The standalone server
requires client mTLS (`SHARDKV_CLIENT_REQUIRE_MTLS=1` and the three
`SHARDKV_CLIENT_TLS_*` files) plus encrypted storage configured through
`SHARDKV_WAL_KEY_FILE` or `SHARDKV_WAL_KEYRING_FILE`. The Raft node additionally requires peer mTLS
(`SHARDKV_RAFT_REQUIRE_TLS=1` and the three `SHARDKV_RAFT_TLS_*` files).
The gateway requires backend mTLS and exact backend identity validation at startup. In production mode it additionally requires inbound client mTLS and `SHARDKV_CLIENT_REQUIRE_MTLS=1`. The legacy replica transport requires mTLS
and encrypted ReplicaLog storage in production mode. The legacy server
follower-replication mode is also blocked. This gate is a safety interlock,
not a production-readiness certification; do not unset it to bypass these
limitations in a production deployment.

### Legacy replica transport mTLS

The legacy asynchronous ReplicaLog TCP transport now requires mutual TLS; it has
no plaintext mode or downgrade fallback. Configure the existing
`SHARDKV_REPLICA_TLS_CA`, `SHARDKV_REPLICA_TLS_CERT`, and `SHARDKV_REPLICA_TLS_KEY`
files on each sender and receiver. The certificate URI SAN identifies the
local node as `spiffe://shardkv/raft/node/<node-id>`. Set
`SHARDKV_REPLICA_NODE_ID` to that local certificate identity and
`SHARDKV_REPLICA_PEER_ID` to the one authorized remote node identity. On a
sender, the peer ID is the receiver; on a receiver, it is the authorized
sender. Each connection validates the CA chain and exact peer URI SAN before
reading or applying a replication frame. Missing or partial credentials,
plaintext clients, untrusted certificates, and mismatched identities fail
closed. This legacy single-upstream mode does not provide dynamic peer
authorization; deploy a distinct receiver endpoint and identity policy for
each authorized sender.

### ReplicaLog key rotation and compaction

`ReplicaLog::compact()` rewrites every retained record under the configured active key into a new checksummed `SKG1` generation. It fsyncs the temporary generation, atomically renames it over the active log, then fsyncs the containing directory before returning success. Before rename, the prior generation remains authoritative. If the process or machine stops after rename but before directory fsync completes, recovery may observe either complete generation; retain every historical key until compaction returns successfully and a subsequent restart using only the active key succeeds. After any compaction error, restart before further writes; the in-memory instance deliberately blocks writes because its descriptor may refer to the replaced inode. This procedure applies only to ReplicaLog; Engine WAL, Raft state, snapshots, and backups have separate key dependencies.

