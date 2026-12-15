# Physical power-loss validation drill

This runbook is deliberately separate from CI. A process kill, SIGKILL, injected
write failure, or container restart does not reproduce loss of host power,
volatile controller cache, or storage-device write cache. Do not describe those
tests as physical power-loss certification.

## Required test environment

- A disposable dedicated Linux host or VM with an isolated data volume.
- A hypervisor or remotely controlled power switch capable of an abrupt stop.
  Do not use a graceful guest shutdown.
- A separate witness machine that records every acknowledged write, request
  identifier, and committed Raft index outside the test host.
- The exact filesystem, mount options, kernel, block device, controller cache
  policy, and storage firmware intended for deployment.
- A tested copy of every encryption key, signing key, CA bundle, and CRL needed
  for recovery. Never use production-only keys for destructive testing.

## Test procedure

1. Record the host, filesystem, block device, mount options, and cache/power-loss
   protection configuration. Confirm the cluster is disposable.
2. Start the cluster with encrypted WAL, encrypted Raft snapshots, and the same
   TLS/CRL policy intended for deployment.
3. Run a workload that writes unique monotonically numbered values. The witness
   must durably record each successful client acknowledgement and its returned
   commit index on a different machine.
4. Trigger abrupt power removal at varied points: during sustained writes,
   during WAL append/fsync, after snapshot creation, during snapshot compaction,
   during key rotation, and during backup publication.
5. Restore power without repairing or cleaning the data directory. Start the
   cluster with the original keyring and certificates.
6. Verify that every acknowledged committed write is present, no committed
   index regressed, the WAL and snapshots pass integrity checks, and the cluster
   can elect a leader and commit new writes.
7. Repeat with different timing offsets and with each node as the interrupted
   host. Preserve logs, witness records, device telemetry, and checksums.

## Acceptance criteria

- No acknowledged committed write is lost.
- Recovery either succeeds from a valid committed snapshot/WAL prefix or fails
  closed without silently accepting corrupted state.
- Interrupted key rotation selects a complete valid generation; it never mixes
  key IDs or reuses an AEAD nonce.
- Backup manifests and payload authentication still verify after recovery.
- The cluster returns to quorum and can complete a fresh write/read cycle.

## What CI currently proves

CI runs unit and integration fault-injection tests, a three-process loopback
network-chaos test with delay and packet loss, a follower partition/heal test,
and SIGKILL leader recovery. Those tests are useful crash/recovery evidence,
but they do not cut power to a physical host or validate a real controller's
volatile write cache. Record this drill as **not performed** until it has been
executed on the intended hardware and the evidence has been reviewed.
