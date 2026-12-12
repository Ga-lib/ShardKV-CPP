# Release qualification status

This report separates repository-tested behavior from infrastructure claims that
cannot be established by the available GitHub-hosted runner.

## Verified baseline

- Repository: `Ga-lib/ShardKV-CPP`
- Branch: `feature/crash-safe-encrypted-wal`
- Baseline implementation commit: `d14b16ea142958b2749625f51da0d5aa02919282`
- Baseline workflow: [48861504386](https://github.com/Ga-lib/ShardKV-CPP/actions/runs/48861504386)
- Result: `build-and-test`, `sanitizers`, and `network-chaos` all passed.
- Documentation follow-up workflow: [48950264074](https://github.com/Ga-lib/ShardKV-CPP/actions/runs/48950264074)
- Result: all three jobs passed for the documentation follow-up commit.

The verified baseline included 4/4 CTest tests in normal and ASan/UBSan
configurations; certificate issuance/renewal/expiry/CRL checks; offline backup
script checks; live snapshot and signed/encrypted backup round trips; health,
readiness, and Prometheus checks; a 500-operation mixed workload with loopback
delay/loss/reordering; follower partition/heal/catch-up; and SIGKILL leader
failover with committed-data verification.

## Additional sustained workload automation

The benchmark now accepts `--duration-seconds` to run a mixed read/write
workload for a minimum duration instead of stopping at a fixed operation count.
The CI network-chaos job now requests a five-minute workload while loopback
network impairment is active.

- Source change: `a842a3ea894aca34c1a4f77b5e6fed96670d3685`
- CI change: `2bc2014ed1b2b8965ddbd052a7a1e6883a1fbaeb`
- The CI result for these latest changes must be checked on the associated
  workflow run before this additional soak is described as passed.

This remains a single GitHub-hosted runner using loopback aliases. It is a
longer local impairment soak, not independent multi-host or WAN validation.

## What repository CI and fault injection can verify

- Process-crash recovery, including SIGKILL of a Raft leader.
- WAL and snapshot recovery under injected write, close, and storage errors.
- Interrupted encryption/key-rotation recovery and integrity rejection.
- Certificate issuance, identity validation, renewal repair, expiry, and CRL checks.
- Signed/encrypted backup verification, restore, and live snapshot failure paths.
- Loopback network delay, packet loss, reordering, partition, healing, and catch-up.
- Sanitizer-detected memory and undefined-behaviour defects.
- Five-minute sustained loopback workload under network impairment, once the
  latest workflow run passes.

## Release gates still open

| Gate | Status | Reason |
|---|---|---|
| Independent multi-host resilience | OPEN | Current runner runs all Raft processes on one host. |
| Abrupt VM termination | NOT RUN | No separately controlled VM/hypervisor is attached to this environment. |
| Physical power-loss validation | NOT RUN | Requires abrupt power control and storage/controller evidence. SIGKILL, VM termination, and injected I/O failures are not equivalent. |
| Production capacity and SLO | OPEN | No target deployment hardware, workload envelope, or SLO has been specified. |
| Independent security review | OPEN | Automated tests do not replace review by an independent security reviewer. |

## No-credential alternatives and their limits

The repository automatically tests process crashes, injected storage faults,
network impairment, backup restore, TLS/CRL behavior, and sanitizer builds.
These require no additional user action once GitHub Actions runs.

A real multi-host cluster requires multiple independently networked hosts. A
GitHub Actions job does not expose a stable inbound network or independent
host provisioning interface suitable for safely forming such a cluster without
an external relay or cloud account. This repository does not contain cloud
credentials, and no credentials should be committed to source control.

A VM-termination drill requires a hypervisor or cloud VM lifecycle API.
Physical power-loss validation requires a remotely controlled power source and
device-level evidence. Neither can be inferred from a container or process kill.

## Evidence acceptance

Do not close a gate based only on a green CI badge, generated template, or
signed manifest. Review raw logs, host identity evidence, witness provenance,
artifact hashes, and acknowledged-write reconciliation. A signature verifies
manifest integrity and signer identity; it does not independently prove that
the described experiment occurred or that its claims are true.
