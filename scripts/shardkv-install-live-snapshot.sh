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
members=$(sed -n 's/^nodes=//p' "$meta")
[[ -n "$members" ]] || { echo "snapshot metadata has no voter/learner membership" >&2; exit 2; }
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

# Validate the complete membership map before changing any remote node.
while IFS=, read -r node_id target data_dir extra || [[ -n "${node_id:-}" ]]; do
  [[ -z "${node_id:-}" || "$node_id" == \#* ]] && continue
  [[ -z "${extra:-}" && "$node_id" =~ ^[A-Za-z0-9._-]{1,64}$ &&
     "$target" =~ ^[A-Za-z0-9_.@:-]+$ && "$data_dir" =~ ^/[A-Za-z0-9_./-]+$ ]] || {
       echo "invalid node row in CSV" >&2; exit 2;
     }
  printf '%s\n' "$node_id" >>"$tmp"
done <"$nodes"
expected=$(tr ',' '\n' <<<"$members" | sort)
actual=$(sort "$tmp")
[[ -n "$actual" && "$expected" == "$actual" ]] || {
  echo "node list must exactly match snapshot voter and learner membership (without duplicates)" >&2
  exit 1
}

# Preflight every target before copying any part of the snapshot.
# Restores are intentionally destructive and require stopped services and
# genuinely empty data directories on every target.
while IFS=, read -r node_id target data_dir extra || [[ -n "${node_id:-}" ]]; do
  [[ -z "${node_id:-}" || "$node_id" == \#* ]] && continue
  ssh "$target" "set -eu
    if systemctl is-active --quiet '$service'; then
      echo 'refusing live snapshot install while $service is active' >&2
      exit 1
    fi
    test -d '$data_dir' || { echo 'target data directory must already exist' >&2; exit 1; }
    if find '$data_dir' -mindepth 1 -maxdepth 1 -print -quit | grep -q .; then
      echo 'target data directory must be empty before snapshot restore' >&2
      exit 1
    fi"
done <"$nodes"

restore_complete=0
publishing=0
cleanup_restore() {
  local status=$?
  if (( restore_complete == 0 )); then
    while IFS=, read -r node_id target data_dir extra || [[ -n "${node_id:-}" ]]; do
      [[ -z "${node_id:-}" || "$node_id" == \#* ]] && continue
      ssh "$target" "set -eu
        if systemctl is-active --quiet '$service'; then
          echo 'service became active during snapshot restore; manual inspection required' >&2
          exit 1
        fi
        rm -f '$data_dir/raft-snapshot.bin.next' '$data_dir/snapshot.meta.next'
        if test '$publishing' -eq 1; then
          rm -f '$data_dir/raft-snapshot.bin' '$data_dir/snapshot.meta'
          sync -f '$data_dir'
        fi" >/dev/null 2>&1 || echo "warning: could not clean incomplete restore on $node_id ($target)" >&2
    done <"$nodes"
  fi
  rm -f "$tmp"
  exit "$status"
}
trap cleanup_restore EXIT

# Stage the complete payload on every node before publishing any node.
while IFS=, read -r node_id target data_dir extra || [[ -n "${node_id:-}" ]]; do
  [[ -z "${node_id:-}" || "$node_id" == \#* ]] && continue
  scp "$snapshot" "$target:$data_dir/raft-snapshot.bin.next"
  scp "$meta" "$target:$data_dir/snapshot.meta.next"
done <"$nodes"

# Recheck every target after staging and before publishing any node.
while IFS=, read -r node_id target data_dir extra || [[ -n "${node_id:-}" ]]; do
  [[ -z "${node_id:-}" || "$node_id" == \#* ]] && continue
  ssh "$target" "set -eu
    if systemctl is-active --quiet '$service'; then
      echo 'refusing to publish snapshot while $service is active' >&2
      exit 1
    fi
    test -s '$data_dir/raft-snapshot.bin.next'
    test -s '$data_dir/snapshot.meta.next'"
done <"$nodes"

# If any publish step fails, the EXIT trap removes staged and already-published
# snapshot files from every still-stopped target, returning the cluster to empty
# data directories rather than leaving a mixed-generation restore.
publishing=1
while IFS=, read -r node_id target data_dir extra || [[ -n "${node_id:-}" ]]; do
  [[ -z "${node_id:-}" || "$node_id" == \#* ]] && continue
  ssh "$target" "set -eu
    if systemctl is-active --quiet '$service'; then
      echo 'refusing to publish snapshot while $service is active' >&2
      exit 1
    fi
    chmod 600 '$data_dir/raft-snapshot.bin.next'
    chmod 600 '$data_dir/snapshot.meta.next'
    mv -f '$data_dir/raft-snapshot.bin.next' '$data_dir/raft-snapshot.bin'
    mv -f '$data_dir/snapshot.meta.next' '$data_dir/snapshot.meta'
    sync -f '$data_dir/raft-snapshot.bin'
    sync -f '$data_dir'"
  echo "installed snapshot on $node_id ($target)"
done <"$nodes"
restore_complete=1
echo "snapshot installed on every configured node; provision the matching storage keyring and peer TLS identities before starting nodes"
