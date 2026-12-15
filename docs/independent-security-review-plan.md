# Independent security review plan

## Review status

This document is a review checklist, not a security certification. An author
or automated coding assistant reviewing its own changes cannot satisfy the
independence requirement. Record the independent reviewer's identity, relevant
experience, scope, date, commit SHA, findings, and disposition separately.

## Review target and rules

- Repository: `Ga-lib/ShardKV-CPP`
- Pull request: [#2](https://github.com/Ga-lib/ShardKV-CPP/pull/2)
- Review the exact PR head SHA. Re-run or invalidate the review if the head
  changes after approval.
- Review all changed files and the complete call paths around security-sensitive
  code, not only the diff snippets.
- Treat test success as supporting evidence, not proof of absence of defects.
- Do not put secrets, private keys, production data, or exploitable payloads in
  review comments or CI logs.
- Findings must include impact, preconditions, affected code, reproduction
  evidence, severity rationale, and a remediation recommendation.

## Required review areas

### 1. Threat model and trust boundaries

- Identify client, gateway, Raft peer, legacy replica, admin socket, filesystem,
  backup operator, CA, witness, and CI trust boundaries.
- Verify the production-mode fail-closed gate cannot be bypassed by partial
  configuration, environment ambiguity, or an alternate binary path.
- Confirm plaintext development modes cannot accidentally bind to untrusted
  interfaces in production.
- Review identity-to-node/client-role mapping and authorization at every entry
  point, including admin and backup operations.

### 2. TLS, identity, certificates, and revocation

- Verify certificate chain, validity, key match, SAN cardinality, URI syntax,
  node/client identity binding, EKU, and role handling.
- Check every Raft RPC and snapshot transfer path for mutual authentication.
- Check gateway-to-backend and legacy replica mTLS for downgrade or identity
  confusion.
- Review CRL parsing, expiry, issuer/chain handling, reload atomicity, and
  behavior when CRLs are missing, stale, malformed, or revoked.
- Confirm failed reloads retain a known-good context and do not partially swap
  trust or identity state.
- Review certificate/key file permissions, symlink handling, ownership, and
  renewal-script command construction.

### 3. Encryption, key lifecycle, and nonce safety

- Review AES-256-GCM key derivation, nonce generation/uniqueness, AAD binding,
  tag verification, framing, version negotiation, and key-ID parsing.
- Check every encrypted store independently: Engine WAL/snapshots, Raft logs
  and metadata, ReplicaLog, outbox, live snapshot metadata, and backup payloads.
- Verify missing/wrong keys, unknown IDs, truncated headers, incomplete tails,
  corrupted complete records, and unsupported versions fail closed.
- Review keyring permissions, hard-link/symlink checks, key selection,
  historical-key retention, rotation ordering, interrupted rotation recovery,
  compaction, and key retirement.
- Confirm plaintext-to-encrypted migration is explicit and cannot silently
  downgrade or overwrite recoverable data.

### 4. Durability and crash consistency

- Trace write, fsync, rename, directory fsync, truncate, close, and error paths.
- Verify acknowledged writes have the documented durability semantics.
- Check atomic publication and recovery for WAL, snapshots, key-ID sidecars,
  Raft state, backup staging, and restore.
- Review concurrent access, process locks, descriptor ownership, partial
  writes, short reads, disk-full, permission errors, and restart races.
- Validate backup verification and restore use the exact authenticated bytes
  and cannot publish partial or path-traversing content.

### 5. Network protocol and distributed state

- Review framing, size limits, parser bounds, integer overflow, timeouts,
  connection exhaustion, worker queues, and malformed input behavior.
- Review Raft term/index invariants, quorum calculations, joint membership,
  learner promotion, stale peers, snapshot installation, and failover.
- Check replay, duplicate requests, conflicting sequence numbers, request
  ordering, stale endpoints, and resource exhaustion.
- Distinguish the asynchronous legacy replication mode from quorum-committed
  Raft semantics in all claims and operational guidance.

### 6. Operational scripts, CI, and supply chain

- Review shell quoting, strict mode, temporary files, permissions, cleanup,
  SSH host-key validation, remote command injection, and failure handling.
- Review workflow permissions, untrusted pull-request execution, artifact
  retention, third-party action pinning, dependency provenance, and secret
  exposure.
- Confirm evidence validators reject traversal, symlinks, duplicate paths,
  digest mismatch, invalid signatures, and untrusted witness keys.
- Check generated reports do not imply that unperformed infrastructure tests
  have passed.

## Finding severity and release gates

Use the reviewer's documented severity taxonomy. At minimum, block merge for
unresolved critical/high issues, authentication or authorization bypass,
plaintext downgrade, cryptographic misuse, loss/corruption of acknowledged
committed data, or backup/restore paths that can publish unauthenticated data.
Medium/low findings require explicit owner, remediation or accepted-risk
rationale, and tracking issue.

The review is complete only when the independent reviewer submits a GitHub
review on the exact head SHA and the review disposition is recorded. A
self-review, passing CodeQL workflow, or clean automated test run does not
satisfy this gate.

## Reviewer report template

- Reviewer and independence/conflict statement:
- Date and exact commit SHA:
- Scope and files/components reviewed:
- Threat model and assumptions:
- Critical/high findings:
- Medium/low findings:
- Tests or manual validation performed:
- Areas not reviewed and residual risks:
- Finding disposition and retest evidence:
- Final recommendation: approve / request changes / unable to conclude.

## Merge gate

Keep PR #2 open and unmerged until the independent review is complete, all
blocking findings are fixed and retested, required CI checks pass on the final
head SHA, and the repository owner authorizes merge. This checklist does not
grant approval or represent a completed independent audit.
