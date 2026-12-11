#!/usr/bin/env bash
set -euo pipefail
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/newcerts" "$root/fakebin" "$root/remote-node"
touch "$root/index.txt"
printf '1000\n' >"$root/serial"
printf '1000\n' >"$root/crlnumber"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$root/ca.key" \
  -out "$root/ca.crt" -days 90 -subj /CN=ShardKV-Rotation-Test-CA \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' >/dev/null 2>&1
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
default_crl_days = 30
crl_extensions = crl_ext
[ crl_ext ]
authorityKeyIdentifier = keyid:always
CONF
openssl ca -gencrl -config "$root/openssl.cnf" -out "$root/ca.crl" -batch >/dev/null 2>&1
chmod 600 "$root/ca.key"
printf 'raft-test,testnode,%s\n' "$root/remote-node" >"$root/nodes.csv"

cat >"$root/fakebin/ssh" <<'SSH'
#!/usr/bin/env bash
set -euo pipefail
target=$1
shift
[[ "$target" == testnode ]] || exit 2
exec bash -c "$*"
SSH
cat >"$root/fakebin/scp" <<'SCP'
#!/usr/bin/env bash
set -euo pipefail
source=$1
destination=$2
if [[ "$source" == *:* ]]; then
  remote_path=${source#*:}
  cp "$remote_path" "$destination"
elif [[ "$destination" == *:* ]]; then
  remote_path=${destination#*:}
  cp "$source" "$remote_path"
else
  cp "$source" "$destination"
fi
SCP
cat >"$root/fakebin/systemctl" <<'SYSTEMCTL'
#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  is-active) exit 0 ;;
  kill) exit 0 ;;
  *) exit 2 ;;
esac
SYSTEMCTL
chmod 700 "$root/fakebin/"*

PATH="$root/fakebin:$PATH" bash scripts/shardkv-rotate-certificates.sh \
  "$root/nodes.csv" "$root/ca.crt" "$root/ca.key" "$root/ca.crl" \
  shardkv-raft-node.service 90 30
openssl verify -CAfile "$root/ca.crt" -CRLfile "$root/ca.crl" -crl_check \
  "$root/remote-node/node.crt" >/dev/null
openssl x509 -in "$root/remote-node/node.crt" -noout -ext subjectAltName | \
  grep -q 'spiffe://shardkv/raft/node/raft-test'
[[ "$(stat -c '%a' "$root/remote-node/node.key")" == 600 ]]
key_hash=$(sha256sum "$root/remote-node/node.key" | awk '{print $1}')

# A second scheduled run must not rotate a healthy certificate unnecessarily.
PATH="$root/fakebin:$PATH" bash scripts/shardkv-rotate-certificates.sh \
  "$root/nodes.csv" "$root/ca.crt" "$root/ca.key" "$root/ca.crl" \
  shardkv-raft-node.service 90 30
[[ "$key_hash" == "$(sha256sum "$root/remote-node/node.key" | awk '{print $1}')" ]]

# A trusted, unexpired certificate with the wrong URI SAN must be renewed.
openssl req -new -key "$root/remote-node/node.key" -out "$root/wrong-identity.csr" \
  -subj /CN=raft-test >/dev/null 2>&1
cat >"$root/wrong-identity.ext" <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth,serverAuth
subjectAltName=URI:spiffe://shardkv/raft/node/another-node
EXT
openssl x509 -req -in "$root/wrong-identity.csr" -CA "$root/ca.crt" \
  -CAkey "$root/ca.key" -CAcreateserial -days 90 -sha256 \
  -extfile "$root/wrong-identity.ext" -out "$root/remote-node/node.crt" >/dev/null 2>&1
PATH="$root/fakebin:$PATH" bash scripts/shardkv-rotate-certificates.sh \
  "$root/nodes.csv" "$root/ca.crt" "$root/ca.key" "$root/ca.crl" \
  shardkv-raft-node.service 90 30
openssl x509 -in "$root/remote-node/node.crt" -noout -ext subjectAltName | \
  grep -q 'spiffe://shardkv/raft/node/raft-test'
identity_repaired_key=$(sha256sum "$root/remote-node/node.key" | awk '{print $1}')
[[ "$identity_repaired_key" != "$key_hash" ]]

# A valid certificate paired with the wrong private key must also be renewed.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
  -out "$root/remote-node/node.key" >/dev/null 2>&1
mismatched_key=$(sha256sum "$root/remote-node/node.key" | awk '{print $1}')
PATH="$root/fakebin:$PATH" bash scripts/shardkv-rotate-certificates.sh \
  "$root/nodes.csv" "$root/ca.crt" "$root/ca.key" "$root/ca.crl" \
  shardkv-raft-node.service 90 30
repaired_key=$(sha256sum "$root/remote-node/node.key" | awk '{print $1}')
[[ "$repaired_key" != "$mismatched_key" ]]
cert_public=$(openssl x509 -in "$root/remote-node/node.crt" -pubkey -noout | \
  openssl pkey -pubin -outform DER | sha256sum | awk '{print $1}')
key_public=$(openssl pkey -in "$root/remote-node/node.key" -pubout -outform DER | \
  sha256sum | awk '{print $1}')
[[ "$cert_public" == "$key_public" ]]
echo "certificate issuance, identity/key validation, renewal idempotence, and repair tests passed"
