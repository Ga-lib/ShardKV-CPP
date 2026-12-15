# Infrastructure validation evidence bundles

The multi-host and physical power-loss drills are deliberately not simulated by
GitHub Actions. This document defines a reviewable evidence format and a local
validator so operators can collect genuine results without confusing CI fault
injection with infrastructure validation.

## Bundle layout

Create a separate directory for each drill. Keep raw output immutable after
collection and record SHA-256 digests in `manifest.json`.

```text
evidence/
  multi-host-YYYYMMDD/
    manifest.json
    manifest.json.sig
    hosts/
    witness/
    metrics/
    commands/
    logs/
  power-loss-YYYYMMDD/
    manifest.json
    manifest.json.sig
    host/
    witness/
    controller/
    device/
    recovery/
```

The manifest contains an `artifacts` array. Each entry has a relative
`path` and its SHA-256 digest. Paths must stay inside the bundle directory.

## Multi-host manifest

Required fields:

- `schema_version: 1`
- `hosts`: at least three independent host records, each with a unique
  `machine_id`.
- `workload.duration_seconds`: at least 1800.
- `impairments`: includes `delay`, `packet_loss`, and `reordering`.
- `partition_and_heal: true`
- `leader_crash_and_recovery: true`
- `witness.independent_host`, `witness.signature_algorithm: "Ed25519"`, and
  `witness.acknowledged_writes_reconciled: true`. The witness host must not be
  one of the three Raft hosts.

Include host OS/kernel/device metadata, exact commit and binary hashes,
network-interface and qdisc/firewall command logs, time-synchronized node
logs, metrics, client request/acknowledgement records, and post-heal state
comparisons. The witness must be outside the tested cluster.

## Physical power-loss manifest

Required fields:

- `schema_version: 1`
- `test_host.machine_id` and `test_host.storage_device`.
- `witness.independent_host` and `witness.signature_algorithm: "Ed25519"`.
  The witness must not be the test host.
- At least three `abrupt_power_events`, each recording the physical
  controller method, controller evidence, and successful recovery verification.
- `acknowledged_writes_preserved: true` and
  `integrity_checks_passed: true`.

Include the controller's event log, outlet/host identity mapping, device and
filesystem metadata, witness write acknowledgements, pre/post checksums,
recovery logs, and the exact test binary and commit. A process kill, guest
shutdown, reboot command, or container restart is not a physical power-loss
event.

## Starter manifests

Copy and edit the [multi-host manifest template](examples/multi-host-evidence-manifest.example.json) or [power-loss manifest template](examples/power-loss-evidence-manifest.example.json). Replace every placeholder, add all referenced raw files, and calculate each file's SHA-256 digest before validation. Template values are not test results.

## Witness signature and independent verification

The independent witness must sign the exact final `manifest.json` bytes using
an Ed25519 private key held only on the witness host. Store the detached
64-byte signature as `manifest.json.sig`. Never place the private key in the
bundle or on a tested node. Publish the witness public-key SHA-256 fingerprint
through a separate trusted channel before the drill. Reviewers must obtain the
public key and its expected fingerprint independently of the evidence bundle.

On the witness host, after the manifest is finalized:

```bash
openssl pkeyutl -sign -inkey /secure/witness-ed25519-private.pem \
  -rawin -in manifest.json -out manifest.json.sig
```

Run from the repository root, substituting the trusted public key and
fingerprint received out of band:

```bash
python3 scripts/validate_infrastructure_evidence.py --type multi-host \
  --witness-public-key /secure/witness-ed25519-public.pem \
  --witness-public-key-sha256 TRUSTED_PUBLIC_KEY_SHA256 \
  evidence/multi-host-YYYYMMDD

python3 scripts/validate_infrastructure_evidence.py --type power-loss \
  --witness-public-key /secure/witness-ed25519-public.pem \
  --witness-public-key-sha256 TRUSTED_PUBLIC_KEY_SHA256 \
  evidence/power-loss-YYYYMMDD
```

The validator verifies the detached witness signature, checks that the supplied
public-key fingerprint matches the independently pinned value, and verifies
all artifact SHA-256 digests and manifest requirements. A valid signature
establishes who attested to the manifest and that it was not altered after
signing; it does not make false witness statements true. Review the witness's
identity/provenance and raw host/controller records before accepting the drill.
The witness signing key and fingerprint must not be sourced from the bundle
being reviewed.

See [multi-host chaos validation](multi-host-chaos-validation.md) and
[physical power-loss validation](power-loss-validation.md) for execution steps.
