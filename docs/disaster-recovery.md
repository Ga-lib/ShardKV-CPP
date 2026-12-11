# Offline cluster backup and disaster recovery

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

## Limitations

- All cluster processes must remain stopped for the complete capture. This is a coordinated offline consistency barrier, not a live Raft snapshot protocol. It is cluster-wide only if the operator verifies that every process using every listed data directory is stopped and remains stopped until publication completes.
- It preserves each node's own durable files. It does not synthesize a new
  consensus snapshot or repair a cluster whose source files were already
  inconsistent before shutdown.
- Cluster verification and restore accept either the exact encryption key or
  a private keyring directory, allowing historical backup generations to be
  recovered after key rotation. Cluster creation still takes the explicit
  active 32-byte encryption key.
- Perform a restore drill after every backup-policy or key-management change.
