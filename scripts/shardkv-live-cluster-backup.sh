#!/usr/bin/env bash
set -euo pipefail
if [[ $# -ne 7 ]]; then
  echo "usage: $0 <leader-data-dir> <snapshot-bundle-dir> <backup-dir> <shardkv-raft-admin> <shardkv-backup> <signing-private.pem> <backup-32-byte-key>" >&2
  exit 2
fi
data_dir=$1 bundle=$2 backup_dir=$3 admin_bin=$4 backup_bin=$5 signing_key=$6 encryption_key=$7
[[ -x "$admin_bin" && -x "$backup_bin" && -r "$signing_key" && -r "$encryption_key" ]] || {
  echo "admin/backup binaries must be executable and signing/encryption keys readable" >&2
  exit 2
}
[[ ! -e "$bundle" && ! -e "$backup_dir" ]] || {
  echo "snapshot bundle and backup destinations must not already exist" >&2
  exit 2
}
"$admin_bin" "$data_dir" LIVE_SNAPSHOT "$bundle"
[[ -s "$bundle/raft-snapshot.bin" && -s "$bundle/snapshot.meta" ]] || {
  echo "live snapshot command did not produce a complete bundle" >&2
  exit 1
}
"$backup_bin" create "$bundle" "$backup_dir" --signing-key "$signing_key" --encryption-key "$encryption_key"
echo "live Raft cluster snapshot captured, encrypted, and signed: $backup_dir"
