#!/usr/bin/env python3
"""Reproducible three-node Raft workload and leader-failover benchmark."""
import argparse
import math
import os
import shutil
import pathlib
import signal
import socket
import statistics
import subprocess
import tempfile
import time


def create_tls_material(root, node_ids):
    """Create short-lived test certificates for a real three-node mTLS run."""
    ca_key = root / "raft-test-ca.key"
    ca_cert = root / "raft-test-ca.crt"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(ca_key), "-out", str(ca_cert), "-days", "2",
         "-subj", "/CN=ShardKV-Raft-Benchmark-CA"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    storage_key = root / "raft-storage.key"
    storage_key.write_bytes(os.urandom(32))
    os.chmod(storage_key, 0o600)
    materials = {}
    for node_id in node_ids:
        key = root / f"{node_id}.key"
        csr = root / f"{node_id}.csr"
        cert = root / f"{node_id}.crt"
        ext = root / f"{node_id}.ext"
        subprocess.run(
            ["openssl", "req", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(key), "-out", str(csr), "-subj", f"/CN={node_id}"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ext.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=clientAuth,serverAuth\n"
            f"subjectAltName=URI:spiffe://shardkv/raft/node/{node_id}\n",
            encoding="utf-8")
        subprocess.run(
            ["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_cert),
             "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(cert),
             "-days", "2", "-sha256", "-extfile", str(ext)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.chmod(key, 0o600)
        env = os.environ.copy()
        env.update({
            "SHARDKV_RAFT_TLS_CA": str(ca_cert),
            "SHARDKV_RAFT_TLS_CERT": str(cert),
            "SHARDKV_RAFT_TLS_KEY": str(key),
            "SHARDKV_WAL_KEY_FILE": str(storage_key),
        })
        materials[node_id] = env
    return materials


def reserve_port(host="127.0.0.1", used_ports=None):
    used_ports = used_ports if used_ports is not None else set()
    while True:
        sock = socket.socket()
        sock.bind((host, 0))
        port = sock.getsockname()[1]
        if port not in used_ports:
            used_ports.add(port)
            return port, sock
        sock.close()


def request(port, command, timeout=3.0, host="127.0.0.1"):
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((command + "\n").encode())
        data = bytearray()
        while not data.endswith(b"\n"):
            chunk = sock.recv(4096)
            if not chunk:
                raise RuntimeError("server closed connection before replying")
            data.extend(chunk)
            if len(data) > 1024 * 1024:
                raise RuntimeError("oversized server response")
        return data.decode().strip()


def partition_follower(node, block):
    """Isolate one loopback peer in both directions; requires root/iptables."""
    action = "-I" if block else "-D"
    rules = [
        ("INPUT", "-i", "lo", "-s", node["host"]),
        ("OUTPUT", "-o", "lo", "-d", node["host"]),
    ]
    applied = []
    if block:
        if node["process"].poll() is not None:
            raise RuntimeError(f"cannot isolate exited follower {node['id']}")
        # Loopback aliases can share a source address for locally originated
        # connections. Pause this one process as well as dropping packets, so
        # it cannot continue campaigning while its peer path is filtered.
        os.kill(node["process"].pid, signal.SIGSTOP)
    try:
        for chain, interface_flag, interface, address_flag, address in rules:
            command = ["iptables", action, chain, interface_flag, interface,
                       address_flag, address, "-j", "DROP"]
            subprocess.run(command, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            applied.append((chain, interface_flag, interface, address_flag, address))
    except Exception:
        if block:
            for chain, interface_flag, interface, address_flag, address in reversed(applied):
                subprocess.run(
                    ["iptables", "-D", chain, interface_flag, interface,
                     address_flag, address, "-j", "DROP"],
                    check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            os.kill(node["process"].pid, signal.SIGCONT)
        raise
    finally:
        if not block:
            # Always resume the process, even if a firewall rule could not be
            # removed, so a failed cleanup does not strand a stopped node.
            os.kill(node["process"].pid, signal.SIGCONT)

def admin_command(node, command):
    path = node["directory"] / "raft-admin.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(90.0)
        sock.connect(str(path))
        sock.sendall((command + "\n").encode())
        return sock.recv(4096).decode().strip()


def admin_status(node):
    return admin_command(node, "STATUS")


def wait_for_node_caught_up(node, minimum_index, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            status = admin_status(node)
            fields = dict(item.split("=", 1) for item in status.split()[1:] if "=" in item)
            if (status.startswith("OK ") and
                    int(fields.get("last_applied", "0")) >= minimum_index and
                    int(fields.get("apply_lag", "1")) == 0):
                return
        except (OSError, ValueError, KeyError):
            pass
        time.sleep(0.1)
    raise RuntimeError(f"partitioned follower {node['id']} did not catch up to index {minimum_index}")


def metrics_request(port, path):
    with socket.create_connection(("127.0.0.1", port), timeout=2.0) as sock:
        sock.settimeout(2.0)
        sock.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode())
        chunks = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
    return b"".join(chunks).decode(errors="replace")


def parse_info(line):
    if not line.startswith("INFO "):
        raise RuntimeError("unexpected INFO response: " + line)
    return dict(field.split("=", 1) for field in line.split()[1:] if "=" in field)


def leader(nodes):
    leaders = []
    for node in nodes:
        if node["process"].poll() is not None:
            continue
        try:
            info = parse_info(request(node["client"], "INFO", timeout=0.5, host=node["host"]))
            if info.get("role") == "leader":
                leaders.append(node)
        except (OSError, RuntimeError, ValueError):
            pass
    return leaders[0] if len(leaders) == 1 else None


def wait_for_leader(nodes, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        current = leader(nodes)
        if current is not None:
            return current
        for node in nodes:
            if node["process"].poll() is not None:
                log = pathlib.Path(node["log"]).read_text(errors="replace")
                raise RuntimeError(f"Raft node {node['id']} exited: {log[-4000:]}")
        time.sleep(0.1)
    diagnostics = []
    for node in nodes:
        try:
            status = admin_status(node)
        except OSError as error:
            status = f"admin-unavailable:{error}"
        diagnostics.append(f"{node['id']}={status}")
    raise RuntimeError("timed out waiting for exactly one Raft leader; " + "; ".join(diagnostics))

def request_current_leader(nodes, current, command, timeout=8.0):
    """Follow Raft's NOT_LEADER redirect if leadership changes mid-workload."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            response = request(current["client"], command,
                               timeout=min(8.0, max(0.5, deadline-time.monotonic())),
                               host=current["host"])
        except OSError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            current = wait_for_leader(nodes, max(0.5, remaining))
            time.sleep(0.05)
            continue
        prefix = "NOT_LEADER leader_id="
        if response.startswith(prefix):
            leader_id = response[len(prefix):].strip()
            redirected = next((node for node in nodes if node["id"] == leader_id), None)
            current = redirected if redirected is not None else wait_for_leader(
                nodes, max(0.5, deadline-time.monotonic()))
            continue
        transient_errors = (
            "ERROR linearizable read could not confirm a quorum",
            "ERROR linearizable read timed out",
            "ERROR Raft leadership lost before proposal committed",
            "ERROR Raft proposal timed out before quorum commit",
        )
        if response.startswith(transient_errors):
            current = wait_for_leader(nodes, max(0.5, deadline-time.monotonic()))
            time.sleep(0.05)
            continue
        return response, current
    raise RuntimeError("timed out following Raft leader redirects")


def percentile(values, p):
    ordered = sorted(values)
    return ordered[math.ceil(p * len(ordered)) - 1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, help="path to shardkv-raft-node")
    parser.add_argument("--backup-binary", help="optional path to shardkv-backup for signed/encrypted live snapshot round-trip")
    parser.add_argument("--admin-binary", help="optional path to shardkv-raft-admin for live backup wrapper integration")
    parser.add_argument("--operations", type=int, default=100)
    parser.add_argument("--duration-seconds", type=float, default=0.0,
                        help="run the mixed workload for at least this many seconds; zero uses --operations")
    parser.add_argument("--startup-timeout", type=float, default=15.0)
    parser.add_argument("--failover", action="store_true",
                        help="stop the leader and verify a replacement commits and reads data")
    parser.add_argument("--partition-follower", action="store_true",
                        help="isolate one follower with iptables, commit on the majority, then verify catch-up (requires root)")
    parser.add_argument("--crash-leader", action="store_true",
                        help="use SIGKILL rather than graceful shutdown for the failover phase")
    parser.add_argument("--skip-live-snapshot", action="store_true",
                        help="skip live snapshot export/backup checks when running under severe network impairment")
    args = parser.parse_args()
    if args.operations < 2 or args.startup_timeout <= 0 or args.duration_seconds < 0:
        parser.error("--operations must be >= 2, startup timeout positive, and duration non-negative")

    binary = os.path.abspath(args.binary)
    if not os.path.isfile(binary):
        parser.error("Raft node binary does not exist: " + binary)

    with tempfile.TemporaryDirectory(prefix="shardkv-raft-bench-") as root:
        root = pathlib.Path(root)
        nodes = []
        port_reservations = {}
        used_ports = set()
        node_ids = [f"bench-{index}" for index in range(3)]
        tls_environments = create_tls_material(root, node_ids)
        node_hosts = ["127.0.0.1", "127.0.0.2", "127.0.0.3"]
        for index in range(3):
            host = node_hosts[index]
            nodes.append({
                "id": f"bench-{index}",
                "host": host,
                "client": None,
                "raft": None,
                "metrics": None,
                "directory": root / f"node-{index}",
                "log": root / f"node-{index}.log",
            })
            nodes[-1]["client"], client_socket = reserve_port(host, used_ports)
            port_reservations[nodes[-1]["client"]] = client_socket
            nodes[-1]["raft"], raft_socket = reserve_port(host, used_ports)
            port_reservations[nodes[-1]["raft"]] = raft_socket
            nodes[-1]["metrics"], metrics_socket = reserve_port("127.0.0.1", used_ports)
            port_reservations[nodes[-1]["metrics"]] = metrics_socket
        for node in nodes:
            peers = [f'{peer["id"]}@{peer["host"]}:{peer["raft"]}'
                     for peer in nodes if peer is not node]
            command = [binary, node["id"], str(node["directory"]),
                       str(node["client"]), str(node["raft"]), *peers]
            log_file = open(node["log"], "w", encoding="utf-8")
            port_reservations.pop(node["client"]).close()
            port_reservations.pop(node["raft"]).close()
            port_reservations.pop(node["metrics"]).close()
            node_env = dict(tls_environments[node["id"]])
            node_env["SHARDKV_METRICS_PORT"] = str(node["metrics"])
            node_env["SHARDKV_RAFT_BIND_ADDRESS"] = node["host"]
            node_env["SHARDKV_CLIENT_BIND_ADDRESS"] = node["host"]
            node["process"] = subprocess.Popen(
                command, stdout=log_file, stderr=subprocess.STDOUT,
                env=node_env)
            node["log_file"] = log_file

        samples_us = []
        writes = 0
        reads = 0
        try:
            current = wait_for_leader(nodes, args.startup_timeout)
            workload_started = time.monotonic()
            operation_index = 0
            while (operation_index < args.operations or
                   (args.duration_seconds > 0 and
                    time.monotonic() - workload_started < args.duration_seconds)):
                if operation_index % 2 == 0:
                    command = f"SET bench:{operation_index} value:{operation_index}"
                    expected = "OK"
                    writes += 1
                else:
                    key_index = operation_index - 1
                    command = f"GET bench:{key_index}"
                    expected = f"VALUE value:{key_index}"
                    reads += 1
                start = time.perf_counter_ns()
                response, current = request_current_leader(nodes, current, command, timeout=8.0)
                elapsed = (time.perf_counter_ns() - start) / 1000.0
                if response != expected:
                    raise RuntimeError(
                        f"{command!r} returned {response!r}, expected {expected!r}")
                samples_us.append(elapsed)
                operation_index += 1

            actual_duration = time.monotonic() - workload_started
            elapsed_s = sum(samples_us) / 1_000_000.0
            print(
                f"nodes=3 operations={len(samples_us)} writes={writes} reads={reads} "
                f"workload_duration_seconds={actual_duration:.3f} "
                f"latency_us_p50={percentile(samples_us, 0.50):.1f} "
                f"latency_us_p95={percentile(samples_us, 0.95):.1f} "
                f"latency_us_p99={percentile(samples_us, 0.99):.1f} "
                f"measured_operation_latency_sum_seconds={elapsed_s:.3f} "
                f"benchmark_scope=three_node_raft_loopback")
            if not args.skip_live_snapshot:
                # Force a cluster-wide snapshot at one committed NOOP barrier.
                bundle = root / "live-snapshot-bundle"
                snapshot_reply = admin_command(current, f"LIVE_SNAPSHOT {bundle}")
                if not snapshot_reply.startswith("OK snapshot_index="):
                    raise RuntimeError(f"live cluster snapshot failed: {snapshot_reply}")
                snapshot_index = int(snapshot_reply.split("snapshot_index=", 1)[1].split()[0])
                metadata = (bundle / "snapshot.meta").read_text(encoding="utf-8")
                if f"last_included_index={snapshot_index}" not in metadata or not (bundle / "raft-snapshot.bin").is_file():
                    raise RuntimeError("live snapshot bundle is missing its barrier metadata or snapshot payload")
                for node in nodes:
                    if not (node["directory"] / "raft-snapshot.bin").is_file():
                        raise RuntimeError(f"node {node['id']} did not persist the cluster snapshot")
                    status = admin_status(node)
                    fields = dict(item.split("=", 1) for item in status.split()[1:] if "=" in item)
                    if int(fields.get("last_applied", "0")) < snapshot_index:
                        raise RuntimeError(f"node {node['id']} did not apply the live snapshot barrier")
                print(f"live_snapshot=passed barrier_index={snapshot_index} nodes=3")
                if args.backup_binary:
                    backup_binary = os.path.abspath(args.backup_binary)
                    if not os.path.isfile(backup_binary):
                        raise RuntimeError("backup binary does not exist: " + backup_binary)
                    signing_private = root / "backup-signing-private.pem"
                    signing_public = root / "backup-signing-public.pem"
                    backup_key = root / "backup-encryption.key"
                    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519",
                                    "-out", str(signing_private)], check=True)
                    subprocess.run(["openssl", "pkey", "-in", str(signing_private),
                                    "-pubout", "-out", str(signing_public)], check=True)
                    os.chmod(signing_private, 0o600)
                    backup_key.write_bytes(os.urandom(32))
                    os.chmod(backup_key, 0o600)
                    archive = root / "live-snapshot-archive"
                    restored_bundle = root / "restored-live-snapshot"
                    subprocess.run([backup_binary, "create", str(bundle), str(archive),
                                    "--signing-key", str(signing_private),
                                    "--encryption-key", str(backup_key)], check=True)
                    subprocess.run([backup_binary, "verify", str(archive),
                                    "--trusted-key", str(signing_public),
                                    "--encryption-key", str(backup_key)], check=True)
                    subprocess.run([backup_binary, "restore", str(archive), str(restored_bundle),
                                    "--trusted-key", str(signing_public),
                                    "--encryption-key", str(backup_key)], check=True)
                    if not (restored_bundle / "raft-snapshot.bin").is_file() or not (restored_bundle / "snapshot.meta").is_file():
                        raise RuntimeError("signed live snapshot restore is missing required files")
                    print("live_backup=passed signed=1 encrypted=1 verified=1 restored=1")
                    if args.admin_binary:
                        admin_binary = os.path.abspath(args.admin_binary)
                        if not os.path.isfile(admin_binary):
                            raise RuntimeError("admin binary does not exist: " + admin_binary)
                        wrapper_bundle = root / "live-wrapper-bundle"
                        wrapper_archive = root / "live-wrapper-archive"
                        subprocess.run([
                            "bash", "scripts/shardkv-live-cluster-backup.sh",
                            str(current["directory"]), str(wrapper_bundle), str(wrapper_archive),
                            admin_binary, backup_binary, str(signing_private), str(backup_key)
                        ], check=True)
                        subprocess.run([backup_binary, "verify", str(wrapper_archive),
                                        "--trusted-key", str(signing_public),
                                        "--encryption-key", str(backup_key)], check=True)
                        wrapper_restore = root / "live-wrapper-restore"
                        subprocess.run([backup_binary, "restore", str(wrapper_archive), str(wrapper_restore),
                                        "--trusted-key", str(signing_public),
                                        "--encryption-key", str(backup_key)], check=True)
                        if not (wrapper_restore / "raft-snapshot.bin").is_file():
                            raise RuntimeError("live backup wrapper restore is missing the snapshot payload")
                        print("live_backup_wrapper=passed signed=1 encrypted=1 restored=1")

            # Exercise the real HTTP probes and Prometheus scrape on every node.
            for node in nodes:
                health = metrics_request(node["metrics"], "/healthz")
                ready = metrics_request(node["metrics"], "/readyz")
                metrics = metrics_request(node["metrics"], "/metrics")
                if "200 OK" not in health.split("\r\n", 1)[0] or not health.endswith("ok\n"):
                    raise RuntimeError(f"health endpoint failed on {node['id']}: {health[:500]}")
                if "200 OK" not in ready.split("\r\n", 1)[0] or not ready.endswith("ready\n"):
                    raise RuntimeError(f"readiness endpoint failed on {node['id']}: {ready[:500]}")
                if ("shardkv_raft_commit_index " not in metrics or
                        "shardkv_raft_apply_lag " not in metrics or
                        "shardkv_client_requests_total " not in metrics or
                        'shardkv_client_request_duration_seconds_bucket{le="+Inf"}' not in metrics or
                        "shardkv_client_request_duration_seconds_count " not in metrics or
                        "shardkv_process_uptime_seconds " not in metrics):
                    raise RuntimeError(f"Prometheus metrics missing on {node['id']}: {metrics[:1000]}")
            print("observability=passed healthz=3/3 readyz=3/3 prometheus=3/3")
            if args.partition_follower:
                if os.geteuid() != 0 or shutil.which("iptables") is None:
                    raise RuntimeError("--partition-follower requires root and iptables")
                # Metrics scraping and snapshot export take time. Discover the
                # leader immediately before choosing a follower, then verify a
                # live leader remains among the two nodes outside the partition.
                current = wait_for_leader(nodes, args.startup_timeout)
                follower = None
                partitioned = False
                for candidate in nodes:
                    if candidate is current:
                        continue
                    try:
                        candidate_info = parse_info(request(
                            candidate["client"], "INFO", timeout=1.0, host=candidate["host"]))
                    except (OSError, RuntimeError, ValueError):
                        continue
                    if candidate_info.get("role") != "follower":
                        continue
                    partition_follower(candidate, True)
                    try:
                        remaining = [node for node in nodes if node is not candidate]
                        current = wait_for_leader(remaining, min(args.startup_timeout, 6.0))
                        follower = candidate
                        partitioned = True
                        break
                    except RuntimeError:
                        # The candidate may have changed roles between INFO and
                        # SIGSTOP. Resume it and recover the full cluster before
                        # trying another follower; never continue without quorum.
                        partition_follower(candidate, False)
                        current = wait_for_leader(nodes, args.startup_timeout)
                if follower is None or not partitioned:
                    raise RuntimeError("could not isolate a follower while preserving a discoverable majority leader")

                expected_index = 0
                try:
                    for index in range(args.operations, args.operations + 12):
                        response, current = request_current_leader(
                            [node for node in nodes if node is not follower],
                            current, f"SET partition:{index} committed", timeout=30.0)
                        if response != "OK":
                            raise RuntimeError(f"majority write failed during follower partition: {response}")
                    # A snapshot barrier may commit with the remaining majority,
                    # but export must fail closed until every configured voter
                    # has installed the identical snapshot.
                    remaining = [node for node in nodes if node is not follower]
                    current = wait_for_leader(remaining, args.startup_timeout)
                    rejected_bundle = root / "snapshot-must-not-publish-during-partition"
                    snapshot_reply = admin_command(current, f"LIVE_SNAPSHOT {rejected_bundle}")
                    if not snapshot_reply.startswith("ERROR ") or rejected_bundle.exists():
                        raise RuntimeError(
                            "live snapshot must fail closed and publish no bundle while a voter is partitioned: "
                            + snapshot_reply)
                    status_fields = dict(
                        item.split("=", 1) for item in admin_status(current).split()[1:]
                        if "=" in item)
                    expected_index = int(status_fields.get("commit_index", "0"))
                finally:
                    if partitioned:
                        partition_follower(follower, False)
                wait_for_node_caught_up(follower, expected_index)
                print(f"partition=passed isolated={follower['id']} majority_writes=12 live_snapshot_export=rejected healed=1 follower_caught_up={expected_index}")
            if args.failover:
                # Re-discover leadership after a healed follower has resumed;
                # do not assume the pre-partition leader still holds the term.
                current = wait_for_leader(nodes, args.startup_timeout)
                old_leader = current
                if args.crash_leader:
                    old_leader["process"].kill()
                else:
                    old_leader["process"].terminate()
                old_leader["process"].wait(timeout=5)
                remaining = [node for node in nodes if node is not old_leader]
                replacement = wait_for_leader(remaining, args.startup_timeout)
                response, replacement = request_current_leader(remaining, replacement, "SET after-failover durable", timeout=8.0)
                if response != "OK":
                    raise RuntimeError("replacement leader failed to commit after failover: " + response)
                for index in range(0, args.operations, 2):
                    response, replacement = request_current_leader(remaining, replacement, f"GET bench:{index}", timeout=8.0)
                    if response != f"VALUE value:{index}":
                        raise RuntimeError(f"committed key bench:{index} missing after failover")
                response, replacement = request_current_leader(remaining, replacement, "GET after-failover", timeout=8.0)
                if response != "VALUE durable":
                    raise RuntimeError("post-failover write was not readable")
                termination = "SIGKILL" if args.crash_leader else "SIGTERM"
                print(f"failover=passed termination={termination} committed_data=verified replacement_leader=verified")
        finally:
            for node in nodes:
                process = node["process"]
                if process.poll() is None:
                    process.terminate()
            for node in nodes:
                process = node["process"]
                if process.poll() is None:
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                node["log_file"].close()


if __name__ == "__main__":
    main()
