#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat >&2 <<'USAGE'
Usage:
  shardkv-rotate-certificates.sh <nodes.csv> <ca.crt> <ca.key> <crl.pem> <systemd-unit> [validity-days] [renew-before-days]

CSV format:
  node-id,ssh-target,certificate-directory

The node private key and CSR are generated remotely. The CA private key never
leaves the issuer. A node is renewed only when its certificate is missing,
untrusted, revoked, or within the renewal window. Updated CA/CRL files are
distributed and SIGHUP is sent when their contents change.
USAGE
  exit 2
}
[[ $# -ge 5 && $# -le 7 ]] || usage
nodes=$1 ca_cert=$2 ca_key=$3 crl=$4 service=$5
days="${6:-90}" renew_before_days="${7:-30}"
ca_passin="${SHARDKV_CA_KEY_PASSIN:-}"
ca_passin_args=()
if [[ -n "$ca_passin" ]]; then ca_passin_args=(-passin "$ca_passin"); fi
[[ -r "$nodes" && -r "$ca_cert" && -r "$ca_key" && -r "$crl" ]] || {
  echo "input file missing or unreadable" >&2; exit 2;
}
[[ "$days" =~ ^[0-9]+$ ]] && (( days >= 1 && days <= 397 )) || {
  echo "validity-days must be 1..397" >&2; exit 2;
}
[[ "$renew_before_days" =~ ^[0-9]+$ ]] && (( renew_before_days >= 1 && renew_before_days <= 180 )) || {
  echo "renew-before-days must be 1..180" >&2; exit 2;
}
[[ "$service" =~ ^[A-Za-z0-9_.@:-]+$ ]] || { echo "invalid systemd unit name" >&2; exit 2; }
openssl x509 -in "$ca_cert" -noout -checkend 86400 >/dev/null
openssl crl -in "$crl" -noout -verify -CAfile "$ca_cert" >/dev/null
next=$(openssl crl -in "$crl" -noout -nextupdate | sed 's/^nextUpdate=//')
[[ -n "$next" ]] && (( $(date -u -d "$next" +%s) > $(date -u +%s) )) || {
  echo "CRL is expired or has no nextUpdate" >&2; exit 2;
}

tmp=$(mktemp -d)
chmod 700 "$tmp"
trap 'rm -rf "$tmp"' EXIT
ids="$tmp/node-ids"
while IFS=, read -r node_id target cert_dir extra || [[ -n "${node_id:-}" ]]; do
  [[ -z "${node_id:-}" || "$node_id" == \#* ]] && continue
  [[ -z "${extra:-}" && "$node_id" =~ ^[A-Za-z0-9._-]{1,64}$ &&
     "$target" =~ ^[A-Za-z0-9_.@:-]+$ && "$cert_dir" =~ ^/[A-Za-z0-9_./-]+$ ]] || {
       echo "invalid node row in CSV" >&2; exit 2;
     }
  printf '%s\n' "$node_id" >>"$ids"
done <"$nodes"
[[ -s "$ids" && $(sort -u "$ids" | wc -l) -eq $(wc -l <"$ids") ]] || {
  echo "node list is empty or contains duplicate IDs" >&2; exit 2;
}

renew_seconds=$((renew_before_days * 86400))
while IFS=, read -r node_id target cert_dir extra || [[ -n "${node_id:-}" ]]; do
  [[ -z "${node_id:-}" || "$node_id" == \#* ]] && continue
  echo "Checking certificate lifecycle for $node_id on $target"
  ssh "$target" "set -eu; install -d -m 700 '$cert_dir'"
  scp "$ca_cert" "$target:$cert_dir/ca.crt.next"
  scp "$crl" "$target:$cert_dir/crl.pem.next"

  state=$(ssh "$target" "set -eu
    cert_san=''
    cert_public=''
    key_public=''
    if test -r '$cert_dir/node.crt' && test -r '$cert_dir/node.key'; then
      cert_san=\$(openssl x509 -in '$cert_dir/node.crt' -noout -ext subjectAltName 2>/dev/null | sed -n '2,\$p' | tr -d '[:space:]' || true)
      cert_public=\$(openssl x509 -in '$cert_dir/node.crt' -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | awk '{print \$1}' || true)
      key_public=\$(openssl pkey -in '$cert_dir/node.key' -pubout -outform DER 2>/dev/null | sha256sum | awk '{print \$1}' || true)
    fi
    if test -r '$cert_dir/node.crt' && test -r '$cert_dir/node.key' &&
       test "\$cert_san" = 'URI:spiffe://shardkv/raft/node/$node_id' &&
       test -n "\$cert_public" && test "\$cert_public" = "\$key_public" &&
       openssl verify -crl_check -CAfile '$cert_dir/ca.crt.next' -CRLfile '$cert_dir/crl.pem.next' '$cert_dir/node.crt' >/dev/null 2>&1 &&
       openssl x509 -in '$cert_dir/node.crt' -noout -checkend $renew_seconds >/dev/null 2>&1; then
      changed=0
      if ! cmp -s '$cert_dir/ca.crt.next' '$cert_dir/ca.crt'; then
        mv -f '$cert_dir/ca.crt.next' '$cert_dir/ca.crt'; changed=1
      else rm -f '$cert_dir/ca.crt.next'; fi
      if ! cmp -s '$cert_dir/crl.pem.next' '$cert_dir/crl.pem'; then
        mv -f '$cert_dir/crl.pem.next' '$cert_dir/crl.pem'; changed=1
      else rm -f '$cert_dir/crl.pem.next'; fi
      if test "\$changed" -eq 1; then
        if systemctl is-active --quiet '$service'; then
          systemctl kill --signal=HUP --kill-whom=main '$service'
          echo TRUST_UPDATED
        else
          echo TRUST_UPDATED_INACTIVE
        fi
      else
        echo CURRENT
      fi
    else
      echo RENEW
    fi")
  if [[ "$state" == CURRENT ]]; then
    echo "$node_id certificate remains valid; no reload required"
    continue
  fi
  if [[ "$state" == TRUST_UPDATED || "$state" == TRUST_UPDATED_INACTIVE ]]; then
    echo "$node_id trust bundle/CRL updated; service state: ${state#TRUST_UPDATED}"
    continue
  fi
  [[ "$state" == RENEW ]] || { echo "unexpected remote certificate state: $state" >&2; exit 1; }

  ssh "$target" "set -eu
    umask 077
    rm -f '$cert_dir/node.key.next' '$cert_dir/node.csr.next'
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
  openssl x509 -req -in "$tmp/$node_id.csr" -CA "$ca_cert" -CAkey "$ca_key" "${ca_passin_args[@]}" \
    -CAcreateserial -days "$days" -sha256 -extfile "$tmp/$node_id.ext" \
    -out "$tmp/$node_id.crt"
  scp "$tmp/$node_id.crt" "$target:$cert_dir/node.crt.next"
  reload_state=$(ssh "$target" "set -eu
    chmod 600 '$cert_dir/node.key.next'
    chmod 644 '$cert_dir/node.crt.next' '$cert_dir/ca.crt.next' '$cert_dir/crl.pem.next'
    mv -f '$cert_dir/node.key.next' '$cert_dir/node.key'
    mv -f '$cert_dir/node.crt.next' '$cert_dir/node.crt'
    mv -f '$cert_dir/ca.crt.next' '$cert_dir/ca.crt'
    mv -f '$cert_dir/crl.pem.next' '$cert_dir/crl.pem'
    rm -f '$cert_dir/node.csr.next'
    if systemctl is-active --quiet '$service'; then
      systemctl kill --signal=HUP --kill-whom=main '$service'
      echo RELOAD_SENT
    else
      echo RELOAD_DEFERRED
    fi")
  echo "$node_id certificate renewed; service reload state: $reload_state"
done <"$nodes"
