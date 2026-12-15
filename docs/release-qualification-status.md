# Release qualification status

This report separates repository-tested behavior from infrastructure claims
that cannot be established by the available GitHub-hosted runner.

## Latest automated verification

- Repository: `Ga-lib/ShardKV-CPP`
- Branch: `feature/crash-safe-encrypted-wal`
- Tested source commit: `fb6d2aa4b202dbc26b5db9d665143769a250c702`
- C++ CI run [48962244287](https://github.com/Ga-lib/ShardKV-CPP/actions/runs/48962244287): passed.
- CodeQL workflow run [48962244217](https://github.com/Ga-lib/ShardKV-CPP/actions/runs/48962244217): passed.
- CI evidence artifact [16611284949](https://github.com/Ga-lib/ShardKV-CPP/actions/runs/48962244287/artifacts/16611284949)
- Artifact SHA-256: `48990d7f46fb234c9657498d510bfe4c535ace7c9ea795a9ce1a8b3eb8f05ed7`

The C++ CI run completed build-and-test, sanitizers, and network-chaos. The
network-chaos evidence records a five-minute mixed workload under loopback
delay/loss/reordering (300.084 seconds; 2,403 operations), health/readiness/
metrics checks on 3/3 local nodes, follower isolation and majority writes,
live-snapshot rejection while isolated, healing and catch-up to index 66,
SIGKILL leader failover, and signed/encrypted backup verification and restore.
Three evidence files were uploaded.

The benchmark declares its scope as `three_node_raft_loopback`. These results
are a local regression and resilience signal, not independent-host or
production capacity evidence. The CodeQL workflow passed; this statement does
not assert that the repository has zero open code-scanning alerts.

## Existing automated coverage

Repository CI and tests cover:

- Normal build/tests and AddressSanitizer/UndefinedBehaviorSanitizer.
- Process-crash recovery, including SIGKILL of a Raft leader.
- WAL/snapshot recovery and injected write, close, and storage errors.
- Interrupted encryption/key-rotation recovery and integrity rejection.
- Certificate issuance, identity validation, renewal repair, expiry, and CRL checks.
- Signed/encrypted backup verification, restore, and live snapshot failure paths.
- Loopback network delay, packet loss, reordering, partition, healing, and catch-up.
- Five-minute sustained mixed workload under loopback network impairment.

## Release gates still open

| Gate | Status | Reason |
|---|---|---|
| Independent multi-host resilience | OPEN | Current CI runs all Raft processes on one host. |
| Abrupt VM termination | NOT RUN | No separately controlled VM/hypervisor is attached. |
| Physical power-loss validation | NOT RUN | Requires abrupt physical power control and storage/controller evidence. |
| Production capacity and SLO | OPEN | Target hardware, workload envelope, and approved SLO thresholds are not defined. |
| Independent security review | OPEN | An external reviewer must inspect the exact PR head and record findings. |
| PR review and merge | OPEN | PR #2 is ready for review, but remains unmerged pending the security gate. |

## Qualification plans and procedures

- [Multi-host chaos validation](multi-host-chaos-validation.md) defines
  independent voter hosts, an external witness, impairment, partition/heal,
  leader failure, and reconciliation.
- [Physical power-loss validation](power-loss-validation.md) defines a
  destructive power-controller drill and explicitly excludes SIGKILL or
  graceful shutdown as substitutes.
- [Infrastructure evidence bundles](infrastructure-evidence.md) defines
  signed manifests, raw artifacts, and validation commands. A valid signature
  proves manifest integrity and signer identity, not that the experiment claims
  are true.
- [Production capacity and SLO qualification](production-capacity-slo-validation.md)
  defines the profile freeze, SLO sheet, workload matrix, metrics, and
  acceptance report. No production SLO is claimed until an owner approves
  thresholds and target hardware is tested.
- [Independent security review plan](independent-security-review-plan.md)
  defines the external audit scope and merge-blocking findings.

## Infrastructure limits

A real multi-host cluster requires multiple independently networked hosts and
a separate witness. The current GitHub-hosted workflow does not provide the
required stable cross-host network or independent host provisioning.

Physical power-loss validation requires a remotely controlled power source
and device-level evidence. A VM termination drill requires a separately
controlled hypervisor or cloud VM lifecycle API. Neither is connected here.

Production capacity/SLO validation requires representative target hardware,
dataset, traffic profile, and approved thresholds. The loopback benchmark has
no production timing threshold and cannot be extrapolated into one.

## Evidence acceptance

Do not close a gate based only on a green CI badge, generated template, or
signed manifest. Review raw logs, host identity evidence, witness provenance,
artifact hashes, and acknowledged-write reconciliation. A signature verifies
manifest integrity and signer identity; it does not independently prove that
the described experiment occurred or that its claims are true.
