#!/usr/bin/env python3
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

VALIDATOR = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "validate_infrastructure_evidence.py"


class EvidenceValidatorTests(unittest.TestCase):
    def run_validator(self, kind, manifest, files=None, artifact_entries=None, tamper_manifest=False):
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            root = base / "bundle"
            root.mkdir()
            artifacts = []
            for name, content in (files or {"logs/run.log": "real evidence\\n"}).items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
                artifacts.append({"path": name, "sha256": hashlib.sha256(content.encode()).hexdigest()})
            manifest["artifacts"] = artifact_entries if artifact_entries is not None else artifacts
            manifest_bytes = json.dumps(manifest, sort_keys=True).encode()
            manifest_path = root / "manifest.json"
            manifest_path.write_bytes(manifest_bytes)

            private_key = base / "witness-private.pem"
            public_key = base / "witness-public.pem"
            signature_path = root / "manifest.json.sig"
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private_key)],
                           check=True, capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", str(private_key), "-pubout", "-out", str(public_key)],
                           check=True, capture_output=True)
            subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(private_key), "-rawin",
                            "-in", str(manifest_path), "-out", str(signature_path)],
                           check=True, capture_output=True)
            if tamper_manifest:
                manifest_path.write_bytes(manifest_path.read_bytes() + b" ")
            fingerprint = hashlib.sha256(public_key.read_bytes()).hexdigest()
            return subprocess.run([
                sys.executable, str(VALIDATOR), "--type", kind, str(root),
                "--witness-public-key", str(public_key),
                "--witness-public-key-sha256", fingerprint,
            ], text=True, capture_output=True)

    def multi_host(self):
        return {
            "schema_version": 1,
            "hosts": [{"machine_id": f"machine-{i}"} for i in range(3)],
            "workload": {"duration_seconds": 1800},
            "impairments": ["delay", "packet_loss", "reordering"],
            "partition_and_heal": True,
            "leader_crash_and_recovery": True,
            "witness": {"independent_host": "witness-1", "signature_algorithm": "Ed25519", "acknowledged_writes_reconciled": True},
        }

    def power_loss(self):
        return {
            "schema_version": 1,
            "test_host": {"machine_id": "host-1", "storage_device": "/dev/nvme0n1"},
            "witness": {"independent_host": "witness-2", "signature_algorithm": "Ed25519"},
            "abrupt_power_events": [
                {"method": "PDU outlet off", "controller_evidence": "pdu/events.json", "recovery_verified": True}
                for _ in range(3)
            ],
            "acknowledged_writes_preserved": True,
            "integrity_checks_passed": True,
        }

    def test_valid_multi_host_bundle(self):
        result = self.run_validator("multi-host", self.multi_host())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("evidence-bundle-valid", result.stdout)

    def test_rejects_loopback_or_duplicate_hosts(self):
        data = self.multi_host()
        data["hosts"][2]["machine_id"] = "machine-1"
        self.assertNotEqual(self.run_validator("multi-host", data).returncode, 0)

    def test_rejects_short_run(self):
        data = self.multi_host()
        data["workload"]["duration_seconds"] = 1799
        self.assertNotEqual(self.run_validator("multi-host", data).returncode, 0)

    def test_valid_power_loss_bundle(self):
        result = self.run_validator("power-loss", self.power_loss(), {
            "logs/recovery.log": "recovered\n", "pdu/events.json": "{\"events\":3}\n"
        })
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_rejects_sigkill_as_power_loss(self):
        data = self.power_loss()
        data["abrupt_power_events"][0]["method"] = "SIGKILL"
        self.assertNotEqual(self.run_validator("power-loss", data).returncode, 0)

    def test_rejects_hash_mismatch(self):
        data = self.multi_host()
        result = self.run_validator("multi-host", data, {"logs/run.log": "tampered\\n"},
                                    [{"path": "logs/run.log", "sha256": "0" * 64}])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SHA-256 mismatch", result.stderr)

    def test_rejects_missing_artifact(self):
        data = self.multi_host()
        result = self.run_validator("multi-host", data, {},
                                    [{"path": "missing.log", "sha256": "0" * 64}])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing or empty evidence artifact", result.stderr)

    def test_rejects_tampered_manifest_signature(self):
        result = self.run_validator("multi-host", self.multi_host(), tamper_manifest=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("witness signature verification failed", result.stderr)

    def test_rejects_witness_inside_test_cluster(self):
        data = self.multi_host()
        data["witness"]["independent_host"] = "machine-1"
        result = self.run_validator("multi-host", data)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("outside the tested cluster", result.stderr)


if __name__ == "__main__":
    unittest.main()
