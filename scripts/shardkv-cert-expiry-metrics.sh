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
  local identity="$1" path="$2" ca="$3" crl="$4" expiry epoch trusted=0
  if [[ ! -r "$path" ]]; then
    printf 'shardkv_tls_certificate_valid{identity="%s"} 0\n' "$identity"
    printf 'shardkv_tls_certificate_expiring_soon{identity="%s"} 1\n' "$identity"
    failed=1
    return
  fi
  if ! expiry=$(openssl x509 -in "$path" -noout -enddate 2>/dev/null | sed 's/^notAfter=//') ||
     ! epoch=$(date -u -d "$expiry" +%s 2>/dev/null); then
    printf 'shardkv_tls_certificate_valid{identity="%s"} 0\n' "$identity"
    failed=1
    return
  fi
  if [[ -r "$ca" && -r "$crl" ]] && openssl verify -crl_check_all -CAfile "$ca" -CRLfile "$crl" "$path" >/dev/null 2>&1; then
    trusted=1
  fi
  local valid=0
  if (( epoch > now && trusted == 1 )); then valid=1; else failed=1; fi
  printf 'shardkv_tls_certificate_valid{identity="%s"} %s\n' "$identity" "$valid"
  printf 'shardkv_tls_certificate_expiry_timestamp_seconds{identity="%s"} %s\n' "$identity" "$epoch"
  if (( epoch - now <= warn_seconds )); then
    printf 'shardkv_tls_certificate_expiring_soon{identity="%s"} 1\n' "$identity"
    failed=1
  else
    printf 'shardkv_tls_certificate_expiring_soon{identity="%s"} 0\n' "$identity"
  fi
}

check_crl() {
  local identity="$1" path="$2" ca="$3" next last epoch last_epoch verified=0
  if [[ ! -r "$path" ]] || ! openssl crl -in "$path" -noout >/dev/null 2>&1; then
    printf 'shardkv_tls_crl_valid{identity="%s"} 0\n' "$identity"
    failed=1
    return
  fi
  if [[ -r "$ca" ]] && openssl crl -in "$path" -noout -verify -CAfile "$ca" >/dev/null 2>&1; then
    verified=1
  fi
  if ! next=$(openssl crl -in "$path" -noout -nextupdate 2>/dev/null | sed 's/^nextUpdate=//') ||
     ! last=$(openssl crl -in "$path" -noout -lastupdate 2>/dev/null | sed 's/^lastUpdate=//') ||
     [[ -z "$next" || -z "$last" ]] ||
     ! epoch=$(date -u -d "$next" +%s 2>/dev/null) ||
     ! last_epoch=$(date -u -d "$last" +%s 2>/dev/null); then
    printf 'shardkv_tls_crl_valid{identity="%s"} 0\n' "$identity"
    failed=1
    return
  fi
  local valid=0
  if (( epoch > now && last_epoch <= now && verified == 1 )); then valid=1; else failed=1; fi
  printf 'shardkv_tls_crl_valid{identity="%s"} %s\n' "$identity" "$valid"
  printf 'shardkv_tls_crl_next_update_timestamp_seconds{identity="%s"} %s\n' "$identity" "$epoch"
  printf 'shardkv_tls_crl_last_update_timestamp_seconds{identity="%s"} %s\n' "$identity" "$last_epoch"
}

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
exec 3>&1
exec 1>"$tmp"
if [[ -n "${SHARDKV_RAFT_TLS_CERT:-}" || -n "${SHARDKV_RAFT_TLS_CRL:-}" ]]; then
  check_cert raft_peer "${SHARDKV_RAFT_TLS_CERT:-}" "${SHARDKV_RAFT_TLS_CA:-}" "${SHARDKV_RAFT_TLS_CRL:-}"
  check_crl raft_peer "${SHARDKV_RAFT_TLS_CRL:-}" "${SHARDKV_RAFT_TLS_CA:-}"
fi
if [[ -n "${SHARDKV_CLIENT_TLS_CERT:-}" || -n "${SHARDKV_CLIENT_TLS_CRL:-}" ]]; then
  check_cert client_listener "${SHARDKV_CLIENT_TLS_CERT:-}" "${SHARDKV_CLIENT_TLS_CA:-}" "${SHARDKV_CLIENT_TLS_CRL:-}"
  check_crl client_listener "${SHARDKV_CLIENT_TLS_CRL:-}" "${SHARDKV_CLIENT_TLS_CA:-}"
fi
exec 1>&3
if [[ -n "$metrics_file" ]]; then
  mkdir -p "$(dirname "$metrics_file")"
  install -m 644 "$tmp" "$metrics_file.tmp"
  mv -f "$metrics_file.tmp" "$metrics_file"
else
  cat "$tmp"
fi
exit "$failed"
