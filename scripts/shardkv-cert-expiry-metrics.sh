#!/usr/bin/env bash
set -euo pipefail

warn_days="${SHARDKV_CERT_WARN_DAYS:-30}"
if ! [[ "$warn_days" =~ ^[0-9]+$ ]] || (( warn_days < 1 )); then
  echo "SHARDKV_CERT_WARN_DAYS must be a positive integer" >&2
  exit 2
fi
warn_seconds=$((warn_days * 86400))
now=$(date -u +%s)
failed=0
metrics_file="${SHARDKV_TLS_METRICS_FILE:-}"

check_cert() {
  local identity="$1" path="$2" expiry
  if [[ ! -r "$path" ]]; then
    printf 'shardkv_tls_certificate_valid{identity="%s"} 0\n' "$identity"
    printf 'shardkv_tls_certificate_expiring_soon{identity="%s"} 1\n' "$identity"
    failed=1
    return
  fi
  if ! expiry=$(openssl x509 -in "$path" -noout -enddate 2>/dev/null | sed 's/^notAfter=//'); then
    printf 'shardkv_tls_certificate_valid{identity="%s"} 0\n' "$identity"
    failed=1
    return
  fi
  local epoch
  if ! epoch=$(date -u -d "$expiry" +%s 2>/dev/null); then
    printf 'shardkv_tls_certificate_valid{identity="%s"} 0\n' "$identity"
    failed=1
    return
  fi
  printf 'shardkv_tls_certificate_valid{identity="%s"} %s\n' "$identity" "$((epoch > now ? 1 : 0))"
  printf 'shardkv_tls_certificate_expiry_timestamp_seconds{identity="%s"} %s\n' "$identity" "$epoch"
  if (( epoch - now <= warn_seconds )); then
    printf 'shardkv_tls_certificate_expiring_soon{identity="%s"} 1\n' "$identity"
    failed=1
  else
    printf 'shardkv_tls_certificate_expiring_soon{identity="%s"} 0\n' "$identity"
  fi
}

check_crl() {
  local identity="$1" path="$2" next epoch
  if [[ ! -r "$path" ]] || ! openssl crl -in "$path" -noout >/dev/null 2>&1; then
    printf 'shardkv_tls_crl_valid{identity="%s"} 0\n' "$identity"
    failed=1
    return
  fi
  if ! next=$(openssl crl -in "$path" -noout -nextupdate 2>/dev/null | sed 's/^nextUpdate=//') || [[ -z "$next" ]]; then
    printf 'shardkv_tls_crl_valid{identity="%s"} 0\n' "$identity"
    failed=1
    return
  fi
  if ! epoch=$(date -u -d "$next" +%s 2>/dev/null); then
    printf 'shardkv_tls_crl_valid{identity="%s"} 0\n' "$identity"
    failed=1
    return
  fi
  printf 'shardkv_tls_crl_valid{identity="%s"} %s\n' "$identity" "$((epoch > now ? 1 : 0))"
  printf 'shardkv_tls_crl_next_update_timestamp_seconds{identity="%s"} %s\n' "$identity" "$epoch"
  if (( epoch <= now )); then failed=1; fi
}

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
exec 3>&1
exec 1>"$tmp"
for spec in \
  "raft_peer:${SHARDKV_RAFT_TLS_CERT:-}:${SHARDKV_RAFT_TLS_CRL:-}" \
  "client_listener:${SHARDKV_CLIENT_TLS_CERT:-}:${SHARDKV_CLIENT_TLS_CRL:-}"; do
  IFS=: read -r identity cert crl <<<"$spec"
  if [[ -n "$cert" || -n "$crl" ]]; then
    check_cert "$identity" "$cert"
    check_crl "$identity" "$crl"
  fi
done
exec 1>&3
if [[ -n "$metrics_file" ]]; then
  mkdir -p "$(dirname "$metrics_file")"
  chmod 700 "$(dirname "$metrics_file")"
  install -m 600 "$tmp" "$metrics_file.tmp"
  mv -f "$metrics_file.tmp" "$metrics_file"
else
  cat "$tmp"
fi
exit "$failed"
