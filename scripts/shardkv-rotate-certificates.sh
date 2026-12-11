#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat >&2 <<'USAGE'
Usage:
  shardkv-rotate-certificates.sh <nodes.csv> <ca.crt> <ca.key> <crl.pem> <systemd-unit> [validity-days]

CSV format (one node per line):
  node-id,ssh-target,certificate-directory

The remote directory receives node.crt, node.key, ca.crt, and crl.pem.
The private key is generated on the node and never copied to the issuer.
After staging all files, the script atomically renames each file and sends
SIGHUP to the service's main process. Configure ShardKV TLS environment
paths to these files before using this workflow.
USAGE
  exit 2
}
[[ $# -ge 5 && $# -le 6 ]] || usage
nodes=$1 ca_cert=$2 ca_key=$3 crl=$4 service=$5 days="${6:-30}"
[[ -r "$nodes" && -r "$ca_cert" && -r "$ca_key" && -r "$crl" ]] || { echo "input file missing or unreadable" >&2; exit 2; }
[[ "$days" =~ ^[0-9]+$ ]] && (( days >= 1 && days <= 397 )) || { echo "validity-days must be 1..397" >&2; exit 2; }
[[ "$service" =~ ^[A-Za-z0-9_.@:-]+$ ]] || { echo "invalid systemd unit name" >&2; exit 2; }
openssl x509 -in "$ca_cert" -noout >/dev/null
openssl crl -in "$crl" -noout -verify -CAfile "$ca_cert" >/dev/null
next=$(openssl crl -in "$crl" -noout -nextupdate | sed 's/^nextUpdate=//')
[[ -n "$next" ]] && (( $(date -u -d "$next" +%s) > $(date -u +%s) )) || { echo "CRL is expired or has no nextUpdate" >&2; exit 2; }

tmp=$(mktemp -d)
chmod 700 "$tmp"
trap 'rm -rf "$tmp"' EXIT
while IFS=, read -r node_id target cert_dir extra || [[ -n "${node_id:-}" ]]; do
  [[ -z "${node_id:-}" || "$node_id" == \#* ]] && continue
  [[ -z "${extra:-}" && "$node_id" =~ ^[A-Za-z0-9._-]{1,64}$ &&
     "$target" =~ ^[A-Za-z0-9_.@:-]+$ && "$cert_dir" =~ ^/[A-Za-z0-9_./-]+$ ]] || {
       echo "invalid node row in CSV" >&2; exit 2;
     }
  echo "Issuing certificate for $node_id on $target"
  ssh "$target" "set -eu
    umask 077
    install -d -m 700 '$cert_dir'
    openssl req -new -newkey rsa:3072 -nodes \
      -keyout '$cert_dir/node.key.next' -out '$cert_dir/node.csr.next' \
      -subj '/CN=$node_id'
    chmod 600 '$cert_dir/node.key.next' '$cert_dir/node.csr.next'"
  scp "$target:$cert_dir/node.csr.next" "$tmp/$node_id.csr"
  cat >"$tmp/$node_id.ext" <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth,serverAuth
subjectAltName=URI:spiffe://shardkv/raft/node/$node_id
EXT
  openssl x509 -req -in "$tmp/$node_id.csr" -CA "$ca_cert" -CAkey "$ca_key" \
    -CAcreateserial -days "$days" -sha256 -extfile "$tmp/$node_id.ext" \
    -out "$tmp/$node_id.crt"
  scp "$tmp/$node_id.crt" "$target:$cert_dir/node.crt.next"
  scp "$ca_cert" "$target:$cert_dir/ca.crt.next"
  scp "$crl" "$target:$cert_dir/crl.pem.next"
  ssh "$target" "set -eu
    chmod 600 '$cert_dir/node.key.next'
    chmod 644 '$cert_dir/node.crt.next' '$cert_dir/ca.crt.next' '$cert_dir/crl.pem.next'
    mv -f '$cert_dir/node.key.next' '$cert_dir/node.key'
    mv -f '$cert_dir/node.crt.next' '$cert_dir/node.crt'
    mv -f '$cert_dir/ca.crt.next' '$cert_dir/ca.crt'
    mv -f '$cert_dir/crl.pem.next' '$cert_dir/crl.pem'
    rm -f '$cert_dir/node.csr.next'
    systemctl kill --signal=HUP --kill-whom=main '$service'"
  echo "Reload signal sent to $node_id"
done <"$nodes"
