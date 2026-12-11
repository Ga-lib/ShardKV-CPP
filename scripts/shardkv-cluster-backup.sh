#!/usr/bin/env bash
set -euo pipefail
umask 077

usage() {
  cat >&2 <<'USAGE'
Usage:
  shardkv-cluster-backup.sh create <nodes.csv> <backup-dir> --signing-key <private.pem> --encryption-key <32-byte-key>
  shardkv-cluster-backup.sh verify <backup-dir> --trusted-key <public.pem> (--encryption-key <32-byte-key> | --keyring <0700-dir>)
  shardkv-cluster-backup.sh restore <backup-dir> <destination> --trusted-key <public.pem> (--encryption-key <32-byte-key> | --keyring <0700-dir>)

nodes.csv format (one node per line):
  node-a,/srv/shardkv/node-a
  node-b,/srv/shardkv/node-b

All cluster nodes MUST be stopped for the entire create operation. This is an
offline consistency barrier, not a live Raft snapshot protocol.
USAGE
  exit 2
}

fail() { echo "cluster backup error: $*" >&2; exit 1; }
require_tool() { command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"; }

verify_cluster() {
  local backup="$1" trusted="$2" key_option="$3" key_path="$4"
  local -a key_args=("$key_option" "$key_path")
  [[ "$key_option" == "--encryption-key" || "$key_option" == "--keyring" ]] || fail "unsupported backup key option"
  [[ -d "$backup" && ! -L "$backup" ]] || fail "backup directory is missing or is a symlink"
  [[ -f "$backup/CLUSTER-MANIFEST" && -f "$backup/CLUSTER-MANIFEST.sig" ]] || fail "cluster manifest/signature missing"
  openssl pkeyutl -verify -pubin -inkey "$trusted" -rawin \
    -in "$backup/CLUSTER-MANIFEST" -sigfile "$backup/CLUSTER-MANIFEST.sig" >/dev/null ||
    fail "cluster manifest signature verification failed"
  local header
  IFS= read -r header < "$backup/CLUSTER-MANIFEST"
  [[ "$header" == "SHARDKV-CLUSTER-BACKUP-1" ]] || fail "unsupported cluster manifest version"
  local id manifest_hash signature_hash extra count=0
  declare -A verified_nodes=()
  while read -r id manifest_hash signature_hash extra; do
    [[ -n "$id" ]] || continue
    [[ "$id" =~ ^[A-Za-z0-9._-]{1,64}$ && "$manifest_hash" =~ ^[a-f0-9]{64}$ && "$signature_hash" =~ ^[a-f0-9]{64}$ && -z "${extra:-}" ]] || fail "invalid cluster manifest entry"
    [[ -z "${verified_nodes[$id]+x}" ]] || fail "duplicate node ID in cluster manifest: $id"
    verified_nodes[$id]=1
    count=$((count+1))
    local node_dir="$backup/$id"
    [[ -d "$node_dir" && ! -L "$node_dir" ]] || fail "missing node backup: $id"
    [[ "$(sha256sum "$node_dir/MANIFEST.sha256" | awk '{print $1}')" == "$manifest_hash" ]] ||
      fail "node manifest digest mismatch: $id"
    [[ "$(sha256sum "$node_dir/MANIFEST.sig" | awk '{print $1}')" == "$signature_hash" ]] ||
      fail "node signature digest mismatch: $id"
    "$backup_bin" verify "$node_dir" --trusted-key "$trusted" "${key_args[@]}" >/dev/null ||
      fail "node backup verification failed: $id"
  done < <(tail -n +2 "$backup/CLUSTER-MANIFEST")
  (( count >= 1 )) || fail "cluster manifest contains no node backups"
}

[[ $# -ge 1 ]] || usage
mode="$1"; shift
require_tool openssl
require_tool sha256sum
require_tool flock
backup_bin="${SHARDKV_BACKUP_BIN:-./build/shardkv-backup}"
[[ -x "$backup_bin" ]] || fail "backup executable not found: $backup_bin (set SHARDKV_BACKUP_BIN if needed)"

case "$mode" in
  create)
    [[ $# -eq 6 && "$3" == "--signing-key" && "$5" == "--encryption-key" ]] || usage
    nodes_file="$1"; destination="$2"; signing_key="$4"; encryption_key="$6"
    [[ -f "$nodes_file" && ! -L "$nodes_file" ]] || fail "nodes CSV missing or symlinked"
    [[ ! -e "$destination" && ! -L "$destination" ]] || fail "destination already exists"
    parent="$(dirname "$destination")"; mkdir -p "$parent"
    stage="$(mktemp -d "$parent/.shardkv-cluster-backup.XXXXXX")"
    cleanup() { [[ -z "${stage:-}" ]] || rm -rf -- "$stage"; }
    trap cleanup EXIT
    declare -A seen=()
    count=0
    while IFS=, read -r id data_dir extra || [[ -n "${id:-}" ]]; do
      [[ -n "${id:-}" ]] || continue
      [[ "${id:0:1}" == "#" ]] && continue
      [[ "$id" =~ ^[A-Za-z0-9._-]{1,64}$ && -n "${data_dir:-}" && -z "${extra:-}" ]] ||
        fail "invalid node row; expected node-id,data-directory"
      [[ -z "${seen[$id]+x}" ]] || fail "duplicate node ID: $id"
      seen[$id]=1
      [[ -d "$data_dir" && ! -L "$data_dir" && -d "$data_dir/engine" ]] ||
        fail "node data directory is missing or invalid: $id"
      local_lock="$data_dir/engine/.shardkv.lock"
      if [[ -e "$local_lock" ]]; then
        flock -n "$local_lock" -c true || fail "node $id is running; stop every cluster node before backup"
      fi
      count=$((count+1))
      node_rows[$count]="$id"
      node_dirs[$count]="$data_dir"
    done < "$nodes_file"
    (( count >= 1 )) || fail "nodes CSV contains no nodes"
    for ((i=1;i<=count;i++)); do
      id="${node_rows[$i]}"; data_dir="${node_dirs[$i]}"
      if [[ -e "$data_dir/engine/.shardkv.lock" ]]; then
        flock -n "$data_dir/engine/.shardkv.lock" -c true ||
          fail "node $id started during backup; aborting incomplete cluster backup"
      fi
      "$backup_bin" create "$data_dir" "$stage/$id" --signing-key "$signing_key" --encryption-key "$encryption_key"
    done
    # Recheck every node after copying all members. Operators must still
    # prevent service restarts until this command publishes the completed set.
    for ((i=1;i<=count;i++)); do
      id="${node_rows[$i]}"; data_dir="${node_dirs[$i]}"
      if [[ -e "$data_dir/engine/.shardkv.lock" ]]; then
        flock -n "$data_dir/engine/.shardkv.lock" -c true ||
          fail "node $id restarted before cluster backup publication"
      fi
    done
    {
      echo "SHARDKV-CLUSTER-BACKUP-1"
      for ((i=1;i<=count;i++)); do
        id="${node_rows[$i]}"
        printf '%s %s %s\n' "$id" \
          "$(sha256sum "$stage/$id/MANIFEST.sha256" | awk '{print $1}')" \
          "$(sha256sum "$stage/$id/MANIFEST.sig" | awk '{print $1}')"
      done
    } > "$stage/CLUSTER-MANIFEST"
    openssl pkeyutl -sign -inkey "$signing_key" -rawin \
      -in "$stage/CLUSTER-MANIFEST" -out "$stage/CLUSTER-MANIFEST.sig"
    chmod 600 "$stage/CLUSTER-MANIFEST" "$stage/CLUSTER-MANIFEST.sig"
    mv -- "$stage" "$destination"
    stage=""
    trap - EXIT
    echo "offline cluster backup created and signed: $destination"
    ;;
  verify)
    [[ $# -eq 5 && "$2" == "--trusted-key" && ( "$4" == "--encryption-key" || "$4" == "--keyring" ) ]] || usage
    backup="$1"; trusted="$3"; key_option="$4"; key_path="$5"
    verify_cluster "$backup" "$trusted" "$key_option" "$key_path"
    echo "cluster manifest, node signatures, and encrypted payloads verified"
    ;;
  restore)
    [[ $# -eq 6 && "$3" == "--trusted-key" && ( "$5" == "--encryption-key" || "$5" == "--keyring" ) ]] || usage
    backup="$1"; destination="$2"; trusted="$4"; key_option="$5"; key_path="$6"
    local -a key_args=("$key_option" "$key_path")
    verify_cluster "$backup" "$trusted" "$key_option" "$key_path"
    [[ ! -e "$destination" && ! -L "$destination" ]] || fail "restore destination already exists"
    parent="$(dirname "$destination")"; mkdir -p "$parent"
    stage="$(mktemp -d "$parent/.shardkv-cluster-restore.XXXXXX")"
    cleanup() { [[ -z "${stage:-}" ]] || rm -rf -- "$stage"; }
    trap cleanup EXIT
    while read -r id manifest_hash signature_hash extra; do
      [[ -n "${id:-}" ]] || continue
      "$backup_bin" restore "$backup/$id" "$stage/$id" --trusted-key "$trusted" "${key_args[@]}"
    done < <(tail -n +2 "$backup/CLUSTER-MANIFEST")
    mv -- "$stage" "$destination"
    stage=""
    trap - EXIT
    echo "cluster restore staged and published: $destination"
    ;;
  *) usage ;;
esac
