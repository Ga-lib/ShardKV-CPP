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
    hosts/
    witness/
    metrics/
    commands/
    logs/
  power-loss-YYYYMMDD/
    manifest.json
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
- `witness.independent_host` and
  `witness.acknowledged_writes_reconciled: true`.

Include host OS/kernel/device metadata, exact commit and binary hashes,
network-interface and qdisc/firewall command logs, time-synchronized node
logs, metrics, client request/acknowledgement records, and post-heal state
comparisons. The witness must be outside the tested cluster.

## Physical power-loss manifest

Required fields:

- `schema_version: 1`
- `test_host.machine_id` and `test_host.storage_device`.
- `witness.independent_host`.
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

## Validate a collected bundle

Run from the repository root:

```bash
python3 scripts/validate_infrastructure_evidence.py --type multi-host evidence/multi-host-YYYYMMDD
python3 scripts/validate_infrastructure_evidence.py --type power-loss evidence/power-loss-YYYYMMDD
```

The validator checks manifest requirements, safe artifact paths, file presence,
and SHA-256 digests. A successful result means only that the bundle is
structurally complete and its referenced files match the supplied digests.
It does not independently prove the truth of the claims or reproduce the drill.
Review raw logs and witness records before accepting a result.

See [multi-host chaos validation](multi-host-chaos-validation.md) and
[physical power-loss validation](power-loss-validation.md) for execution steps.
