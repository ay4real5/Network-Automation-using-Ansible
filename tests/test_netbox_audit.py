from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import netbox_audit  # noqa: E402


class TestNetBoxAudit(unittest.TestCase):
    def test_compliant_device_has_no_findings(self) -> None:
        intended = {
            "dc1-n9k-spine01": {
                "ntp_servers": ["192.0.2.123", "198.51.100.123"],
                "require_ssh_v2": True,
                "bgp_peers": ["192.0.2.21", "198.51.100.10"],
                "vlans": [10, 20, 30],
            }
        }
        actual = {
            "dc1-n9k-spine01": {
                "ntp_servers": ["192.0.2.123", "198.51.100.123"],
                "ssh_v2_enabled": True,
                "bgp_peers": {"192.0.2.21": "Established", "198.51.100.10": "Established"},
                "vlans": [10, 20, 30, 99],
            }
        }
        report = netbox_audit.run_audit(intended, actual)
        self.assertTrue(report.compliant)
        self.assertEqual(report.devices_checked, 1)
        self.assertEqual(report.findings, [])
        self.assertIn("PASS", report.to_markdown())

    def test_detects_missing_ntp_ssh_bgp_and_vlan_drift(self) -> None:
        intended = {
            "dc1-asr-edge01": {
                "ntp_servers": ["192.0.2.123", "198.51.100.123"],
                "require_ssh_v2": True,
                "bgp_peers": ["203.0.113.1", "203.0.113.5"],
                "vlans": [10, 20],
            }
        }
        actual = {
            "dc1-asr-edge01": {
                "ntp_servers": ["192.0.2.123"],
                "ssh_v2_enabled": False,
                "bgp_peers": {"203.0.113.1": "Active"},
                "vlans": [10],
            }
        }
        report = netbox_audit.run_audit(intended, actual)
        self.assertFalse(report.compliant)
        categories = {f.category for f in report.findings}
        self.assertEqual(categories, {"ntp", "security", "bgp", "vlan"})
        severities = {f.category: f.severity for f in report.findings}
        self.assertEqual(severities["security"], "HIGH")
        self.assertEqual(severities["vlan"], "HIGH")
        self.assertIn("FAIL", report.to_markdown())

    def test_unreachable_device_reports_critical(self) -> None:
        intended = {"isp-mx-gw01": {"bgp_peers": ["203.0.113.1"]}}
        report = netbox_audit.run_audit(intended, {})
        self.assertFalse(report.compliant)
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(report.findings[0].severity, "CRITICAL")
        self.assertEqual(report.findings[0].category, "reachability")

    def test_cli_fail_on_drift_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            intended_path = Path(tmp) / "intended.json"
            actual_path = Path(tmp) / "actual.json"
            intended_path.write_text(json.dumps({"r1": {"require_ssh_v2": True}}), encoding="utf-8")
            actual_path.write_text(json.dumps({"r1": {"ssh_v2_enabled": False}}), encoding="utf-8")

            exit_code = netbox_audit.main(
                [
                    "--intended",
                    str(intended_path),
                    "--actual",
                    str(actual_path),
                    "--format",
                    "json",
                    "--fail-on-drift",
                ]
            )
            self.assertEqual(exit_code, 1)


if __name__ == "__main__":
    unittest.main()
