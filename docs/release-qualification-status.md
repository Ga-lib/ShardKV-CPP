# Release qualification status

This report separates repository-tested behavior from infrastructure claims
that cannot be established by the available GitHub-hosted runner.

## Latest automated verification

- Repository: `Ga-lib/ShardKV-CPP`
- Default branch: `main`
- Current documentation commit: `a3a39ea4320fecef645da65c9f66c6d045fa30bb`
- C++ CI push run [50973947899](https://github.com/Ga-lib/ShardKV-CPP/actions/runs/50973947899): passed on 2026-12-22 against the current documentation commit.
- CodeQL push run [50973947876](https://github.com/Ga-lib/ShardKV-CPP/actions/runs/50973947876): passed on 2026-12-22 against the current documentation commit.
- Scheduled CodeQL run [52305123382](https://github.com/Ga-lib/ShardKV-CPP/actions/runs/52305123382): passed on 2026-12-28 against the same commit.

The C++ CI run completed all three jobs successfully:
- `build-and-test`: operational-script checks, configuration, build, tests,
  benchmark smoke test, and three-node Raft benchmark/failover smoke test.
- `sanitizers`: AddressSanitizer/UndefinedBehaviorSanitizer build and tests.
- `network-chaos`: sustained loopback impairment workload, follower partition,
  live-snapshot rejection while isolated, healing/catch-up, and SIGKILL leader
  failover.

The scheduled CodeQL job completed initialization, configuration, build, and
analysis successfully. A successful CodeQL workflow does not assert that the
repository has zero open code-scanning alerts. The loopback benchmark and chaos
workload are local regression and resilience signals, not independent-host or
production-capacity evidence. These runs validate commit
`a3a39ea4320fecef645da65c9f66c6d045fa30bb`; they do not validate later commits.

## Existing automated coverage

Repository CI and tests cover:

- Normal build/tests and AddressSanitizer/UndefinedBehaviorSanitizer.
- Process-crash recovery, including SIGKILL of a Raft leader.
- WAL/snapshot recovery and injected write, close, and storage errors.
- Interrupted encryption/key-rotation recovery and integrity rejection.
- Certificate issuance, identity validation, renewal repair, expiry, and CRL checks.
- Signed/encrypted backup verification, restore, and live snapshot failure paths.
- Loopback network delay, packet loss, reordering, partition, healing, and catch-up.
- Sustained mixed workload under loopback network impairment.

## Release gates still open

| Gate | Status | Reason |
|---|---|---|
| Independent multi-host resilience | OPEN | Current CI runs all Raft processes on one host. |
| Abrupt VM termination | NOT RUN | No separately controlled VM/hypervisor is attached. |
| Physical power-loss validation | NOT RUN | Requires abrupt physical power control and storage/controller evidence. |
| Production capacity and SLO | OPEN | Target hardware, workload envelope, and approved SLO thresholds are not defined. |
| Independent security review | OPEN | An external reviewer must inspect the merged source and record findings. |
| PR review and merge | COMPLETE | PR #2 was merged into `main` as commit `7d4cc4a`. |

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
  defines the external audit scope and findings process.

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
