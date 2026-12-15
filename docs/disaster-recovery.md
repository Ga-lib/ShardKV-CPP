# Cluster backup and disaster recovery

## Consistency boundary

The cluster backup command is an **offline** consistency procedure. Stop every
ShardKV storage and Raft process before running it, and keep every node stopped
until it finishes. The tool checks each Engine advisory lock before backup and
again before copying each node. The per-node backup command also acquires that
node's Engine lock. If a node starts during the operation, the procedure aborts.

This avoids taking a moving collection of per-node copies. It is not a live
cluster snapshot protocol and does not coordinate a Raft read barrier or freeze
a running quorum. Do not run it against a live cluster.

## Create

Prepare a CSV with one unique node ID and one node data directory per line:

```text
node-a,/srv/shardkv/node-a
node-b,/srv/shardkv/node-b
node-c,/srv/shardkv/node-c
```

IDs are limited to 64 ASCII letters, digits, dots, underscores, or hyphens.
Paths must not contain commas. Keep the Ed25519 signing key and 32-byte
encryption key outside the node data directories.

With all nodes stopped:

```bash
bash scripts/shardkv-cluster-backup.sh create nodes.csv /backups/cluster-2026-12-11 \
  --signing-key /secure/backup-signing-private.pem \
  --encryption-key /secure/backup-encryption.key
```

The command creates a signed cluster manifest containing each node's signed
backup-manifest digest. Each node payload is encrypted and authenticated by
the existing per-node backup format. Publication of the completed cluster
directory is an atomic rename on the destination filesystem. A failed run
removes its staging directory.

## Verify

```bash
bash scripts/shardkv-cluster-backup.sh verify /backups/cluster-2026-12-11 \
  --trusted-key /secure/backup-signing-public.pem \
  --encryption-key /secure/backup-encryption.key
```

Verification checks the cluster signature, each node manifest digest and
signature, and every encrypted payload before restore. For backups encrypted
under different historical keys, use `--keyring /secure/backup-keyring` instead
of `--encryption-key`. The keyring directory must be owned by the service user
and mode `0700` or stricter. It contains one `<sha256-key-id>.key` file per
historical 32-byte backup key; each key file must be mode `0600` or stricter.

## Restore

Restore to a new, empty destination. The command verifies the complete cluster
backup first, restores every node into a private staging directory, and
publishes the complete restored directory only after all nodes restore
successfully:

```bash
bash scripts/shardkv-cluster-backup.sh restore /backups/cluster-2026-12-11 /srv/restore/cluster-2026-12-11 \
  --trusted-key /secure/backup-signing-public.pem \
  --encryption-key /secure/backup-encryption.key
```

The resulting directory contains one restored node data directory per node ID.
Before restarting services, verify the node IDs, peer endpoint registry,
committed Raft membership, TLS identities, and key material. Restore into
isolated hosts first; do not start two copies of the same node identity at once.

## Live Raft snapshot backup

For Raft clusters with peer mTLS enabled and encrypted Raft snapshot storage
configured through `SHARDKV_WAL_KEY_FILE` or
`SHARDKV_WAL_KEYRING_FILE`, a leader can create a cluster-wide logical
snapshot while the cluster remains online. The operation briefly serializes
writes, commits a NOOP barrier, creates a snapshot at that exact applied index,
and sends that same snapshot to every configured voter over authenticated
Raft RPC. It fails closed if any voter cannot install the barrier snapshot.

Run on the leader host as the ShardKV service user:

```bash
bash scripts/shardkv-live-cluster-backup.sh \
  /srv/shardkv/node-a \
  /secure/staging/cluster-snapshot-2026-12-11 \
  /backups/cluster-snapshot-2026-12-11 \
  ./build/shardkv-raft-admin ./build/shardkv-backup \
  /secure/backup-signing-private.pem /secure/backup-encryption.key
```

The wrapper invokes the local admin socket, exports the leader's encrypted
snapshot and signed-membership metadata, then encrypts and signs the bundle
with the normal backup utility. The snapshot is encrypted at rest using the
Raft storage key configured on the leader. Retain that storage key/keyring
separately and provision the matching key on every restore node.

To restore, first verify and decrypt the signed bundle into a private staging
directory with `shardkv-backup restore`. Prepare a CSV with exactly one row
per configured voter and learner:

```text
node-a,ops@raft-a,/srv/shardkv/node-a
node-b,ops@raft-b,/srv/shardkv/node-b
node-c,ops@raft-c,/srv/shardkv/node-c
```

Stop every target service and ensure each target data directory is empty.
Then distribute the verified snapshot:

```bash
bash scripts/shardkv-install-live-snapshot.sh \
  /secure/staging/restored-bundle nodes.csv shardkv-raft-node.service
```

The helper checks that the CSV membership exactly matches the snapshot's voter and learner set,
preflights that all services are stopped and directories empty, and installs
the snapshot file with restrictive permissions. Provision the matching storage
keyring, each node's TLS identity, and the correct peer endpoint arguments
before starting the restored cluster. Do not start any node until all snapshot
files have been installed.

This is a logical state snapshot at one committed index. It does not preserve
old Raft terms, log history, host configuration, certificates, or per-node
operating-system state. Restored nodes bootstrap from the snapshot and elect a
new leader. The restore helper is an offline fresh-directory bootstrap, not an
in-place repair tool.

## Offline per-node backup

The existing `shardkv-cluster-backup.sh` workflow remains available for full
stopped-node data-directory images. It requires every cluster process to remain
stopped during capture.

## Limitations

- The live snapshot barrier requires every configured voter to be reachable and to accept the snapshot over mTLS. It pauses new proposals while the barrier is established and the image is installed. It is not a zero-latency operation.
- It preserves each node's own durable files. It does not synthesize a new
  consensus snapshot or repair a cluster whose source files were already
  inconsistent before shutdown.
- The offline per-node cluster wrapper supports either the exact encryption key or
  a private keyring directory, allowing historical backup generations to be
  recovered after key rotation. Cluster creation still takes the explicit
  active 32-byte encryption key.
- Live snapshot restore requires the same Raft storage key/keyring that encrypted the exported snapshot file. Keep that key independently escrowed.
- The live snapshot restore helper requires empty target data directories and stopped services; it does not overwrite existing data.
- Perform a restore drill after every backup-policy or key-management change.
