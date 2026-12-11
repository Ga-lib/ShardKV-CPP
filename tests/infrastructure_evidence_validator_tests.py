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
    def run_validator(self, kind, manifest, files=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            artifacts = []
            for name, content in (files or {"logs/run.log": "real evidence\n"}).items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
                artifacts.append({"path": name, "sha256": hashlib.sha256(content.encode()).hexdigest()})
            manifest["artifacts"] = artifacts
            (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            return subprocess.run([sys.executable, str(VALIDATOR), "--type", kind, str(root)],
                                  text=True, capture_output=True)

    def multi_host(self):
        return {
            "schema_version": 1,
            "hosts": [{"machine_id": f"machine-{i}"} for i in range(3)],
            "workload": {"duration_seconds": 1800},
            "impairments": ["delay", "packet_loss", "reordering"],
            "partition_and_heal": True,
            "leader_crash_and_recovery": True,
            "witness": {"independent_host": "witness-1", "acknowledged_writes_reconciled": True},
        }

    def power_loss(self):
        return {
            "schema_version": 1,
            "test_host": {"machine_id": "host-1", "storage_device": "/dev/nvme0n1"},
            "witness": {"independent_host": "witness-2"},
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
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            evidence = root / "logs" / "run.log"
            evidence.parent.mkdir(parents=True)
            evidence.write_text("tampered", encoding="utf-8")
            data = self.multi_host()
            data["artifacts"] = [{"path": "logs/run.log", "sha256": "0" * 64}]
            (root / "manifest.json").write_text(json.dumps(data), encoding="utf-8")
            result = subprocess.run([sys.executable, str(VALIDATOR), "--type", "multi-host", str(root)],
                                    text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("SHA-256 mismatch", result.stderr)

    def test_rejects_missing_artifact(self):
        data = self.multi_host()
        data["artifacts"] = [{"path": "missing.log"}]
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "manifest.json").write_text(json.dumps(data), encoding="utf-8")
            result = subprocess.run([sys.executable, str(VALIDATOR), "--type", "multi-host", str(root)],
                                    text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
