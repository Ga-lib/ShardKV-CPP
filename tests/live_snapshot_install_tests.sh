#!/usr/bin/env bash
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/bin" "$root/bundle" "$root/node-a" "$root/node-b"
printf 'encrypted-snapshot-fixture\n' >"$root/bundle/raft-snapshot.bin"
cat >"$root/bundle/snapshot.meta" <<'META'
format=SHARDKV_RAFT_LIVE_SNAPSHOT_V1
source_node=node-a
last_included_index=42
last_included_term=7
members=node-a,node-b,node-c
learners=
nodes=node-a,node-b,node-c
META
mkdir -p "$root/node-c"
printf 'node-a,testnode-a,%s\nnode-b,testnode-b,%s\nnode-c,testnode-c,%s\n' \
  "$root/node-a" "$root/node-b" "$root/node-c" >"$root/nodes.csv"

cat >"$root/bin/ssh" <<'SSH'
#!/usr/bin/env bash
set -euo pipefail
target=$1
shift
if [[ -e "$REMOTE_ACTIVE_ROOT/$target.fail-publish" && "$*" == *"mv -f"* ]]; then
  exit 1
fi
REMOTE_TARGET=$target bash -c "$*"
SSH
cat >"$root/bin/scp" <<'SCP'
#!/usr/bin/env bash
set -euo pipefail
source=$1
destination=$2
if [[ "$destination" == *:* ]]; then
  target=${destination%%:*}
  path=${destination#*:}
  [[ -z "${FAIL_SCP_TARGET:-}" || "$FAIL_SCP_TARGET" != "$target" ]] || exit 1
  cp "$source" "$path"
elif [[ "$source" == *:* ]]; then
  path=${source#*:}
  cp "$path" "$destination"
else
  cp "$source" "$destination"
fi
SCP
cat >"$root/bin/systemctl" <<'SYSTEMCTL'
#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == is-active ]] || exit 2
if [[ -e "$REMOTE_ACTIVE_ROOT/$REMOTE_TARGET.active" ]]; then exit 0; fi
exit 3
SYSTEMCTL
chmod 700 "$root/bin/"*
export PATH="$root/bin:$PATH" REMOTE_ACTIVE_ROOT="$root"

bash "$repo_root/scripts/shardkv-install-live-snapshot.sh" \
  "$root/bundle" "$root/nodes.csv" shardkv-raft-node.service
for node in a b c; do
  cmp "$root/bundle/raft-snapshot.bin" "$root/node-$node/raft-snapshot.bin"
  cmp "$root/bundle/snapshot.meta" "$root/node-$node/snapshot.meta"
  [[ "$(stat -c '%a' "$root/node-$node/raft-snapshot.bin")" == 600 ]]
done

# A staging transfer failure must clean every staged partial file.
rm -f "$root/node-"*/raft-snapshot.bin "$root/node-"*/snapshot.meta
if FAIL_SCP_TARGET=testnode-b bash "$repo_root/scripts/shardkv-install-live-snapshot.sh" \
  "$root/bundle" "$root/nodes.csv" shardkv-raft-node.service; then
  echo "restore must fail when one node cannot stage its snapshot" >&2
  exit 1
fi
for node in a b c; do
  [[ -z "$(find "$root/node-$node" -mindepth 1 -maxdepth 1 -print -quit)" ]]
done

# A publish failure after an earlier node was published must roll back the
# already-published node so the cluster is not left in a mixed generation.
touch "$root/testnode-b.fail-publish"
if bash "$repo_root/scripts/shardkv-install-live-snapshot.sh" \
  "$root/bundle" "$root/nodes.csv" shardkv-raft-node.service; then
  echo "restore must fail when one node cannot publish its snapshot" >&2
  exit 1
fi
rm -f "$root/testnode-b.fail-publish"
for node in a b c; do
  [[ -z "$(find "$root/node-$node" -mindepth 1 -maxdepth 1 -print -quit)" ]]
done

# A running service on any target must abort the all-node preflight before
# the script copies or publishes anything to an earlier target.
rm -f "$root/node-"*/raft-snapshot.bin "$root/node-"*/snapshot.meta
touch "$root/testnode-b.active"
if bash "$repo_root/scripts/shardkv-install-live-snapshot.sh" \
  "$root/bundle" "$root/nodes.csv" shardkv-raft-node.service; then
  echo "restore must reject a running target service" >&2
  exit 1
fi
[[ -z "$(find "$root/node-a" -mindepth 1 -maxdepth 1 -print -quit)" ]]
[[ -z "$(find "$root/node-b" -mindepth 1 -maxdepth 1 -print -quit)" ]]

# A non-empty data directory is rejected before any node is modified.
rm -f "$root/testnode-b.active"
printf 'existing-state\n' >"$root/node-b/existing-file"
if bash "$repo_root/scripts/shardkv-install-live-snapshot.sh" \
  "$root/bundle" "$root/nodes.csv" shardkv-raft-node.service; then
  echo "restore must reject a non-empty target directory" >&2
  exit 1
fi
[[ -z "$(find "$root/node-a" -mindepth 1 -maxdepth 1 -print -quit)" ]]
[[ -f "$root/node-b/existing-file" ]]
echo "live snapshot install preflight and atomic staging tests passed"
