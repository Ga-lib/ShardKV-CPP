# ShardKV metrics and alerting

## Per-node metrics

Set `SHARDKV_METRICS_PORT=9108` on each Raft node. The HTTP listener binds
only to loopback and exposes:

- `/healthz`: process-level health.
- `/readyz`: readiness; requires a known leader and zero committed apply lag.
- `/metrics`: Prometheus text exposition for uptime, readiness, role, term,
  commit index, last-applied index, apply lag, configured peer count, client
  request/error totals, and client request latency histogram buckets.

The endpoint is deliberately not exposed on an untrusted network. Run a local
Prometheus agent on each host, or use an authenticated local collector/proxy.
Do not bind the metrics listener to a public interface.

## Prometheus setup

The sample files in `observability/` provide a local scrape configuration
and alert rules. Install one local Prometheus instance per host, replace
`node: replace-with-this-host-node-id` with that host's stable Raft node ID,
and set the node-exporter target only when node_exporter is installed.

For example:

```bash
install -m 644 observability/prometheus.yml /etc/prometheus/prometheus.yml
install -m 644 observability/shardkv-alerts.yml /etc/prometheus/shardkv-alerts.yml
promtool check config /etc/prometheus/prometheus.yml
promtool check rules /etc/prometheus/shardkv-alerts.yml
```

The alert rules cover an unavailable metrics endpoint, Raft readiness loss,
apply lag, client error rate, p99 latency, certificate validity/expiry, and
CRL freshness. Configure Alertmanager separately for delivery, routing,
deduplication, and escalation. The sample rules are starting thresholds, not
a measured production SLO.

## Certificate textfile metrics

The certificate monitor can write to a node_exporter textfile collector
directory using `SHARDKV_TLS_METRICS_FILE`. Configure the five-minute
`shardkv-cert-expiry-metrics.timer` and scrape node_exporter on loopback.
Keep the textfile directory writable only by the monitor service and readable
by node_exporter. The monitor exits nonzero for invalid or near-expiry
credentials; systemd logs retain the failure even when Prometheus is not
available.

## Sustained workload evidence

The CI network-chaos job exercises a three-process loopback cluster under
delay, packet loss, and packet reordering, then tests follower isolation,
live-snapshot rejection, catch-up, and SIGKILL leader recovery. It is not
multi-host evidence. Use [the independent-host validation runbook](multi-host-chaos-validation.md)
for a sustained workload and fault drill on separate Linux hosts. Capture
scrapes and workload latency/error samples throughout the run; do not infer
production SLO compliance from the CI smoke test.
