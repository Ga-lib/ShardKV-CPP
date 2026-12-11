#!/usr/bin/env bash
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
cd "$repo_root"

mock="$tmp/mock-shardkv-backup"
cat > "$mock" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
mode="$1"; shift
case "$mode" in
  create)
    source="$1"; destination="$2"; mkdir -p "$destination"
    printf 'backup for %s\n' "$source" > "$destination/payload"
    printf 'node manifest %s\n' "$source" > "$destination/MANIFEST.sha256"
    printf 'node signature placeholder\n' > "$destination/MANIFEST.sig"
    ;;
  verify)
    [[ -f "$1/MANIFEST.sha256" && -f "$1/MANIFEST.sig" && -f "$1/payload" ]]
    ;;
  restore)
    source="$1"; destination="$2"; mkdir -p "$destination"
    cp "$source/payload" "$destination/restored-payload"
    ;;
  *) exit 2 ;;
esac
MOCK
chmod 700 "$mock"

openssl genpkey -algorithm ED25519 -out "$tmp/signing-private.pem" >/dev/null 2>&1
openssl pkey -in "$tmp/signing-private.pem" -pubout -out "$tmp/signing-public.pem" >/dev/null 2>&1
head -c 32 /dev/zero > "$tmp/encryption.key"
chmod 600 "$tmp/signing-private.pem" "$tmp/encryption.key"
mkdir -p "$tmp/backup-keyring"
chmod 700 "$tmp/backup-keyring"

mkdir -p "$tmp/node-a/engine" "$tmp/node-b/engine"
printf 'node-a,%s\nnode-b,%s\n' "$tmp/node-a" "$tmp/node-b" > "$tmp/nodes.csv"
export SHARDKV_BACKUP_BIN="$mock"

# A held Engine lock must abort before a partial cluster is published.
exec 9>"$tmp/node-b/engine/.shardkv.lock"
flock -n 9
if bash scripts/shardkv-cluster-backup.sh create "$tmp/nodes.csv" "$tmp/blocked" \
    --signing-key "$tmp/signing-private.pem" --encryption-key "$tmp/encryption.key"; then
  echo "backup unexpectedly accepted a running node" >&2
  exit 1
fi
[[ ! -e "$tmp/blocked" ]]
flock -u 9
exec 9>&-

bash scripts/shardkv-cluster-backup.sh create "$tmp/nodes.csv" "$tmp/cluster" \
  --signing-key "$tmp/signing-private.pem" --encryption-key "$tmp/encryption.key"
bash scripts/shardkv-cluster-backup.sh verify "$tmp/cluster" \
  --trusted-key "$tmp/signing-public.pem" --encryption-key "$tmp/encryption.key"
bash scripts/shardkv-cluster-backup.sh restore "$tmp/cluster" "$tmp/restored" \
  --trusted-key "$tmp/signing-public.pem" --encryption-key "$tmp/encryption.key"
[[ -f "$tmp/restored/node-a/restored-payload" && -f "$tmp/restored/node-b/restored-payload" ]]

# Historical backup generations can be verified and restored through the keyring path.
bash scripts/shardkv-cluster-backup.sh verify "$tmp/cluster" \\
  --trusted-key "$tmp/signing-public.pem" --keyring "$tmp/backup-keyring"
bash scripts/shardkv-cluster-backup.sh restore "$tmp/cluster" "$tmp/restored-keyring" \\
  --trusted-key "$tmp/signing-public.pem" --keyring "$tmp/backup-keyring"
[[ -f "$tmp/restored-keyring/node-a/restored-payload" && -f "$tmp/restored-keyring/node-b/restored-payload" ]]

printf 'tamper\n' >> "$tmp/cluster/CLUSTER-MANIFEST"
if bash scripts/shardkv-cluster-backup.sh verify "$tmp/cluster" \
    --trusted-key "$tmp/signing-public.pem" --encryption-key "$tmp/encryption.key"; then
  echo "backup unexpectedly accepted a tampered cluster manifest" >&2
  exit 1
fi

echo "Cluster backup script tests passed"
