#!/usr/bin/env bash
set -euo pipefail
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/newcerts"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$root/ca.key" \
  -out "$root/ca.crt" -days 90 -subj /CN=ShardKV-Test-CA \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "$root/node.key" \
  -out "$root/node.csr" -subj /CN=raft-test >/dev/null 2>&1
cat >"$root/node.ext" <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth,serverAuth
subjectAltName=URI:spiffe://shardkv/raft/node/raft-test
EXT
touch "$root/index.txt"
printf '1000\n' >"$root/serial"
printf '1000\n' >"$root/crlnumber"
cat >"$root/openssl.cnf" <<CONF
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = $root
database = $root/index.txt
new_certs_dir = $root/newcerts
certificate = $root/ca.crt
private_key = $root/ca.key
serial = $root/serial
crlnumber = $root/crlnumber
default_md = sha256
default_days = 60
default_crl_days = 30
policy = policy_any
x509_extensions = node_cert
crl_extensions = crl_ext
[ policy_any ]
commonName = supplied
[ node_cert ]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth,serverAuth
subjectAltName=URI:spiffe://shardkv/raft/node/raft-test
[ crl_ext ]
authorityKeyIdentifier = keyid:always
CONF
openssl ca -config "$root/openssl.cnf" -in "$root/node.csr" -out "$root/node.crt" \
  -batch -notext >/dev/null 2>&1
openssl ca -gencrl -config "$root/openssl.cnf" -out "$root/ca.crl" -batch >/dev/null 2>&1
chmod 600 "$root/node.key" "$root/ca.key"
metrics=$(SHARDKV_CERT_WARN_DAYS=30 \
  SHARDKV_RAFT_TLS_CA="$root/ca.crt" \
  SHARDKV_RAFT_TLS_CERT="$root/node.crt" \
  SHARDKV_RAFT_TLS_CRL="$root/ca.crl" \
  bash scripts/shardkv-cert-expiry-metrics.sh)
grep -q 'shardkv_tls_certificate_valid{identity="raft_peer"} 1' <<<"$metrics"
grep -q 'shardkv_tls_crl_valid{identity="raft_peer"} 1' <<<"$metrics"
if SHARDKV_CERT_WARN_DAYS=120 \
  SHARDKV_RAFT_TLS_CA="$root/ca.crt" \
  SHARDKV_RAFT_TLS_CERT="$root/node.crt" \
  SHARDKV_RAFT_TLS_CRL="$root/ca.crl" \
  bash scripts/shardkv-cert-expiry-metrics.sh >"$root/warning.metrics"; then
  echo "expiry monitor should fail when the certificate is inside the warning window" >&2
  exit 1
fi
grep -q 'shardkv_tls_certificate_expiring_soon{identity="raft_peer"} 1' "$root/warning.metrics"
openssl ca -config "$root/openssl.cnf" -revoke "$root/node.crt" -batch >/dev/null 2>&1
openssl ca -gencrl -config "$root/openssl.cnf" -out "$root/revoked.crl" -batch >/dev/null 2>&1
if SHARDKV_CERT_WARN_DAYS=30 \
  SHARDKV_RAFT_TLS_CA="$root/ca.crt" \
  SHARDKV_RAFT_TLS_CERT="$root/node.crt" \
  SHARDKV_RAFT_TLS_CRL="$root/revoked.crl" \
  bash scripts/shardkv-cert-expiry-metrics.sh >"$root/revoked.metrics"; then
  echo "expiry monitor should fail for a revoked certificate" >&2
  exit 1
fi
grep -q 'shardkv_tls_certificate_valid{identity="raft_peer"} 0' "$root/revoked.metrics"
echo "certificate expiry, CRL freshness, and revocation tests passed"
