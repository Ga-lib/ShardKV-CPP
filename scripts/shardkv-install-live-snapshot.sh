#!/usr/bin/env bash
set -euo pipefail
if [[ $# -ne 3 ]]; then
  echo "usage: $0 <restored-snapshot-bundle-dir> <nodes.csv> <systemd-unit>" >&2
  echo "CSV: node-id,ssh-target,empty-data-directory" >&2
  exit 2
fi
bundle=$1 nodes=$2 service=$3
snapshot="$bundle/raft-snapshot.bin"
meta="$bundle/snapshot.meta"
[[ -s "$snapshot" && -r "$meta" && -r "$nodes" ]] || { echo "snapshot bundle or node list is incomplete" >&2; exit 2; }
[[ "$service" =~ ^[A-Za-z0-9_.@:-]+$ ]] || { echo "invalid systemd unit" >&2; exit 2; }
grep -qx 'format=SHARDKV_RAFT_LIVE_SNAPSHOT_V1' "$meta" || { echo "unsupported live snapshot format" >&2; exit 2; }
members=$(sed -n 's/^members=//p' "$meta")
[[ -n "$members" ]] || { echo "snapshot metadata has no voter membership" >&2; exit 2; }
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

# Validate the complete membership map before changing any remote node.
while IFS=, read -r node_id target data_dir extra || [[ -n "${node_id:-}" ]]; do
  [[ -z "${node_id:-}" || "$node_id" == #* ]] && continue
  [[ -z "${extra:-}" && "$node_id" =~ ^[A-Za-z0-9._-]{1,64}$ &&
     "$target" =~ ^[A-Za-z0-9_.@:-]+$ && "$data_dir" =~ ^/[A-Za-z0-9_./-]+$ ]] || {
       echo "invalid node row in CSV" >&2; exit 2;
     }
  printf '%s\n' "$node_id" >>"$tmp"
done <"$nodes"
expected=$(tr ',' '\n' <<<"$members" | sort)
actual=$(sort "$tmp")
[[ -n "$actual" && "$expected" == "$actual" ]] || {
  echo "node list must exactly match snapshot voter membership (without duplicates)" >&2
  exit 1
}

# Preflight every target before copying any part of the snapshot.
while IFS=, read -r node_id target data_dir extra || [[ -n "${node_id:-}" ]]; do
  [[ -z "${node_id:-}" || "$node_id" == #* ]] && continue
  ssh "$target" "set -eu
    if systemctl is-active --quiet '$service'; then
      echo 'refusing to replace snapshot while service is active' >&2
      exit 1
    fi
    install -d -m 700 '$data_dir'
    for item in '$data_dir'/* '$data_dir'/.[!.]*; do
      test ! -e \"\$item\" || { echo 'restore target must be empty' >&2; exit 1; }
    done"
done <"$nodes"

while IFS=, read -r node_id target data_dir extra || [[ -n "${node_id:-}" ]]; do
  [[ -z "${node_id:-}" || "$node_id" == #* ]] && continue
  scp "$snapshot" "$target:$data_dir/raft-snapshot.bin.next"
  scp "$meta" "$target:$data_dir/snapshot.meta.next"
  ssh "$target" "set -eu
    chmod 600 '$data_dir/raft-snapshot.bin.next'
    chmod 600 '$data_dir/snapshot.meta.next'
    mv -f '$data_dir/raft-snapshot.bin.next' '$data_dir/raft-snapshot.bin'
    mv -f '$data_dir/snapshot.meta.next' '$data_dir/snapshot.meta'"
  echo "installed snapshot on $node_id ($target)"
done <"$nodes"
echo "snapshot installed on every voter; provision the matching storage keyring and peer TLS identities before starting nodes"
