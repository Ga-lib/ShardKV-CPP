# Multi-host Raft chaos and recovery validation

## Scope

This drill validates a real deployment across independent Linux hosts. The
GitHub Actions chaos job uses three processes and loopback aliases on one
runner; it is a regression test, not evidence of WAN or multi-host behaviour.
Run this procedure only against a disposable cluster with dedicated test
hosts, test keys, and an out-of-band management path.

## Required topology

- Three or more independent Linux hosts, each running one Raft voter.
- A dedicated private network interface for Raft traffic. Do not apply traffic
  shaping to the only SSH or management interface.
- A separate load-generator/witness host. It records every acknowledged
  write, its request ID, and the reported Raft commit index outside the cluster.
- Identical build, committed membership, node-specific mTLS certificates,
  CRLs, and storage keyring on the cluster nodes.
- Root access for `tc` and `iptables`; SSH access must remain available while
  Raft traffic is impaired.

Record hostnames, kernel versions, interface names, routes, filesystem,
mount options, storage devices, and the exact commit before testing.

## Baseline

1. Confirm every node reports a leader, a current term, and zero apply lag
   through `shardkv-raft-admin <data-dir> STATUS`.
2. Confirm each node's loopback metrics endpoint reports `ready=1`, the same
   committed membership, and a healthy certificate/CRL monitor.
3. Start a mixed workload from the separate witness host. Use unique,
   monotonically increasing keys and persist every successful response and
   commit index on the witness.
4. Capture baseline throughput, p50/p95/p99 latency, CPU, disk latency, network
   retransmits, commit index, last-applied index, and follower lag.

## Delay, packet loss, and reordering

On each test node, after verifying that no root qdisc is already installed on
the dedicated Raft interface, apply the impairment:

```bash
sudo tc qdisc add dev <raft-interface> root netem \
  delay 50ms 10ms distribution normal loss 1% 25% reorder 0.2% 50%
```

Keep the workload running for at least 30 minutes. Record client errors,
latency percentiles, leader changes, commit progress, apply lag, and disk
latency. Remove only the qdisc installed for this drill:

```bash
sudo tc qdisc del dev <raft-interface> root
```

If the qdisc existed before the drill, stop and arrange a maintenance window;
do not overwrite an existing traffic-control configuration.

## Follower isolation and catch-up

Choose one follower and record its Raft port. On that follower, block inbound
connections to its Raft listener and outbound connections to the other
voters' Raft ports. Keep the SSH management port and client port untouched:

```bash
sudo iptables -I INPUT 1 -i <raft-interface> -p tcp --dport <follower-raft-port> \
  -m comment --comment shardkv-chaos-follower -j DROP
sudo iptables -I OUTPUT 1 -o <raft-interface> -p tcp \
  -m multiport --dports <comma-separated-all-voter-raft-ports> \
  -m comment --comment shardkv-chaos-follower -j DROP
```

Continue the workload through the majority for at least 10 minutes. The
majority must continue committing writes. A live snapshot export must fail
closed while a configured voter cannot install the barrier snapshot; it must
not publish a completed backup bundle.

Heal the partition using the exact same rules with `-D` instead of `-I`.
Verify the isolated follower catches up to the leader's commit index, has zero
apply lag, and returns to readiness. Preserve the witness log and all node
logs. Do not clear unrelated firewall rules.

## Leader crash and recovery

While the workload is active, terminate the current leader with SIGKILL from
the host or orchestration layer. The witness must record the interruption and
continue probing the surviving nodes. Verify that:

- exactly one replacement leader is elected;
- acknowledged committed writes remain readable;
- the new leader commits fresh writes;
- all surviving nodes converge on the committed prefix;
- the restarted former leader rejoins without overwriting committed state;
- no node reports a decreasing committed index.

Repeat with each node serving as leader. Repeat with one follower already
behind due to a previous partition.

## Acceptance and evidence

A run passes only when the external witness can account for every acknowledged
write and every node converges to the same committed state. Preserve raw
metrics, request/commit records, service logs, firewall/qdisc commands, and
hardware/OS metadata with the test report.

This procedure is not automatically executed by the repository's CI. CI covers
a three-process loopback simulation; this runbook must be executed on the
actual target network to claim multi-host validation. Physical power-loss
validation is a separate destructive drill described in
[power-loss validation](power-loss-validation.md).
