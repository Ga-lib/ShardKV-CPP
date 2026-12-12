# Release qualification status

This report records repository-verifiable evidence separately from infrastructure
claims that cannot be established by the current GitHub-hosted CI environment.

## Verified CI run

- Repository: `Ga-lib/ShardKV-CPP`
- Branch: `feature/crash-safe-encrypted-wal`
- Commit: `d14b16ea142958b2749625f51da0d5aa02919282`
- Workflow run: [48861504386](https://github.com/Ga-lib/ShardKV-CPP/actions/runs/48861504386)
- Result: all three jobs completed successfully.

| Job | Verified result |
|---|---|
| `build-and-test` | Build succeeded; 4/4 CTest tests passed; backup, certificate lifecycle, live snapshot restore preflight, benchmark, and three-node Raft smoke checks passed. |
| `sanitizers` | ASan/UBSan build succeeded; 4/4 CTest tests passed. |
| `network-chaos` | 500-operation mixed workload passed with loopback delay/loss/reordering; follower isolation and healing passed; live snapshot export failed closed during isolation; follower caught up; SIGKILL leader failover preserved acknowledged committed data. |

Additional observed output from the run:

- Sustained loopback workload: 500 operations (250 writes, 250 reads).
- Follower partition: majority continued writing; live snapshot export was rejected; follower caught up after healing.
- Live snapshot and signed/encrypted backup create, verify, and restore checks passed.
- Health, readiness, and Prometheus endpoints were reported healthy on all three local nodes.

These results are CI evidence for the exact commit above. The three Raft processes
ran on one GitHub-hosted runner using loopback addresses. This is not a
three-independent-host network test. The benchmark output is not a production
capacity or SLO claim.

## What can be tested without dedicated hardware

The repository CI and fault-injection suite can verify:

- Process-crash recovery, including SIGKILL of the Raft leader.
- WAL and snapshot recovery under injected write, close, and storage errors.
- Interrupted encryption/key-rotation recovery and integrity rejection.
- Certificate issuance, identity validation, renewal repair, expiry, and CRL checks.
- Signed/encrypted backup verification, restore, and live snapshot failure paths.
- Loopback network delay, packet loss, reordering, partition, healing, and catch-up.
- Sanitizer-detected memory and undefined-behaviour defects.

A forced VM termination test can be added only when a VM/hypervisor runtime is
available to the test environment. A process kill is not equivalent to
terminating a VM, and neither is equivalent to removing physical power.

## Release gates that remain open

| Gate | Status | Reason |
|---|---|---|
| Independent multi-host resilience | OPEN | Requires at least three independently hosted Linux nodes and a separate witness. Current CI is single-runner loopback. |
| Abrupt VM termination | NOT RUN | No independently controlled VM/hypervisor is attached to this CI environment. |
| Physical power-loss validation | NOT RUN | Requires abrupt power control and storage/controller evidence. SIGKILL, VM termination, and injected I/O failures cannot certify this. |
| Production capacity and SLO | OPEN | No target deployment profile, hardware, workload envelope, or SLO has been supplied. |
| Independent security review | OPEN | Automated tests do not replace review by an independent security reviewer. |

## How to close the cloud-hosted gates

A cloud-hosted multi-host drill does not require the project owner to own physical
servers. It does require an account in a cloud provider and authorized
provisioning credentials, or an already-provisioned set of VMs. The test needs
three separate nodes plus a separate witness host. Credentials must be supplied
through a secure secret mechanism; they must never be committed to this
repository or pasted into source files.

Until those prerequisites exist, the repository can provide the test harness,
runbook, and evidence validator, but it cannot create real external host
identities or claim that a cloud drill ran.

## Acceptance rule

Do not mark a gate closed based only on a green CI badge, a generated template,
or a signed manifest. Review the raw logs, host identity evidence, witness
provenance, artifact hashes, and recovery reconciliation. A signature verifies
the attestation and manifest integrity; it does not independently prove the
truth of the test claims.
