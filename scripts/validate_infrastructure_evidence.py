#!/usr/bin/env python3
"""Validate an infrastructure evidence bundle without claiming tests were run."""
import argparse
import hashlib
import json
import pathlib
import subprocess
import sys


def fail(message):
    raise ValueError(message)


def load_bundle(root):
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file():
        fail("missing manifest.json")
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"cannot read manifest.json: {exc}")
    if data.get("schema_version") != 1:
        fail("schema_version must be 1")
    return data


def verify_manifest_signature(root, manifest_path, signature_path, public_key_path, expected_fingerprint):
    public_key_path = public_key_path.resolve()
    if public_key_path.is_relative_to(root):
        fail("witness public key must be supplied outside the evidence bundle")
    if not public_key_path.is_file():
        fail("witness public key file is missing")
    fingerprint = hashlib.sha256(public_key_path.read_bytes()).hexdigest()
    if fingerprint != expected_fingerprint.lower():
        fail("witness public-key fingerprint does not match the independently supplied fingerprint")
    if not signature_path.is_file() or signature_path.is_symlink():
        fail("detached manifest signature is missing or is not a regular file")
    if signature_path.stat().st_size != 64:
        fail("Ed25519 detached signature must be exactly 64 bytes")
    try:
        result = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(public_key_path),
             "-rawin", "-in", str(manifest_path), "-sigfile", str(signature_path)],
            text=True, capture_output=True, check=False,
        )
    except OSError as exc:
        fail(f"cannot execute OpenSSL for witness signature verification: {exc}")
    if result.returncode != 0:
        fail("witness signature verification failed")


def verify_artifacts(root, artifacts):
    if not isinstance(artifacts, list) or not artifacts:
        fail("artifacts must be a non-empty list")
    seen = set()
    verified = []
    for item in artifacts:
        if not isinstance(item, dict):
            fail("each artifact must be an object")
        rel = item.get("path")
        if not isinstance(rel, str) or not rel:
            fail("artifact path must be a non-empty string")
        path = pathlib.PurePosixPath(rel)
        if path.is_absolute() or ".." in path.parts:
            fail(f"unsafe artifact path: {rel}")
        if rel in seen:
            fail(f"duplicate artifact path: {rel}")
        seen.add(rel)
        target = root.joinpath(*path.parts)
        resolved = target.resolve()
        if not resolved.is_relative_to(root):
            fail(f"artifact resolves outside bundle directory: {rel}")
        if not target.is_file() or target.stat().st_size == 0:
            fail(f"missing or empty evidence artifact: {rel}")
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        expected = item.get("sha256")
        if not isinstance(expected, str) or len(expected) != 64:
            fail(f"artifact {rel} requires a SHA-256 digest")
        if expected != digest:
            fail(f"SHA-256 mismatch for {rel}")
        verified.append({"path": rel, "sha256": digest, "bytes": target.stat().st_size})
    return verified


def validate_multi_host(data):
    hosts = data.get("hosts")
    if not isinstance(hosts, list) or len(hosts) < 3:
        fail("multi-host evidence requires at least three host records")
    machine_ids = [h.get("machine_id") for h in hosts if isinstance(h, dict)]
    if len(machine_ids) != len(hosts) or any(not x for x in machine_ids):
        fail("every host requires a machine_id")
    if len(set(machine_ids)) < 3:
        fail("hosts must have three distinct machine_id values")
    workload = data.get("workload", {})
    if workload.get("duration_seconds", 0) < 1800:
        fail("multi-host workload duration must be at least 1800 seconds")
    impairments = set(data.get("impairments", []))
    if not {"delay", "packet_loss", "reordering"}.issubset(impairments):
        fail("multi-host evidence must cover delay, packet_loss, and reordering")
    if not data.get("partition_and_heal", False):
        fail("partition_and_heal must be true")
    if not data.get("leader_crash_and_recovery", False):
        fail("leader_crash_and_recovery must be true")
    witness = data.get("witness", {})
    witness_host = witness.get("independent_host")
    if not witness_host or witness_host in machine_ids:
        fail("witness must identify a host outside the tested cluster")
    if witness.get("signature_algorithm") != "Ed25519":
        fail("witness.signature_algorithm must be Ed25519")
    if not witness.get("acknowledged_writes_reconciled", False):
        fail("witness must confirm acknowledged-write reconciliation")


def validate_power_loss(data):
    host = data.get("test_host", {})
    if not host.get("machine_id") or not host.get("storage_device"):
        fail("test_host.machine_id and test_host.storage_device are required")
    witness = data.get("witness", {})
    if not witness.get("independent_host") or witness["independent_host"] == host.get("machine_id"):
        fail("power-loss witness must identify a host independent of the test host")
    if witness.get("signature_algorithm") != "Ed25519":
        fail("witness.signature_algorithm must be Ed25519")
    events = data.get("abrupt_power_events")
    if not isinstance(events, list) or len(events) < 3:
        fail("at least three abrupt_power_events are required")
    for index, event in enumerate(events):
        method = str(event.get("method", "")).lower()
        if not method or method in {"sigkill", "kill", "shutdown", "reboot", "systemctl"}:
            fail(f"event {index} is not evidence of abrupt power removal")
        if not event.get("controller_evidence"):
            fail(f"event {index} requires controller_evidence")
        if not event.get("recovery_verified", False):
            fail(f"event {index} recovery_verified must be true")
    if not data.get("acknowledged_writes_preserved", False):
        fail("acknowledged_writes_preserved must be true")
    if not data.get("integrity_checks_passed", False):
        fail("integrity_checks_passed must be true")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--type", required=True, choices=("multi-host", "power-loss"))
    parser.add_argument("bundle", type=pathlib.Path, help="directory containing manifest.json and evidence files")
    parser.add_argument("--witness-public-key", required=True, type=pathlib.Path,
                        help="trusted Ed25519 public key supplied out of band")
    parser.add_argument("--witness-public-key-sha256", required=True,
                        help="trusted public-key SHA-256 fingerprint obtained out of band")
    parser.add_argument("--signature", type=pathlib.Path,
                        help="detached manifest signature (default: BUNDLE/manifest.json.sig)")
    args = parser.parse_args()
    root = args.bundle.resolve()
    manifest_path = root / "manifest.json"
    signature_path = args.signature or (root / "manifest.json.sig")
    if not signature_path.is_absolute():
        signature_path = root / signature_path
    try:
        data = load_bundle(root)
        verify_manifest_signature(root, manifest_path, signature_path, args.witness_public_key,
                                  args.witness_public_key_sha256)
        if args.type == "multi-host":
            validate_multi_host(data)
        else:
            validate_power_loss(data)
        artifacts = verify_artifacts(root, data.get("artifacts"))
        if args.type == "power-loss":
            included = {item["path"] for item in artifacts}
            for index, event in enumerate(data["abrupt_power_events"]):
                if event["controller_evidence"] not in included:
                    fail(f"event {index} controller_evidence must reference a verified artifact")
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        print(f"INVALID: {exc}", file=sys.stderr)
        return 1
    report = {
        "status": "evidence-bundle-valid",
        "validation_type": args.type,
        "artifact_count": len(artifacts),
        "artifacts": artifacts,
        "witness_signature": "verified",
        "witness_public_key_sha256": args.witness_public_key_sha256.lower(),
        "note": "Manifest signature and artifact hashes verified; test claims still require review of raw evidence and witness provenance.",
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
