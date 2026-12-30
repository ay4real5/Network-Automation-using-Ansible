#!/usr/bin/env python3
"""Compare NetBox intended network state against collected device snapshots.

Zero third-party runtime dependencies are required so this utility can run in
minimal CI runners, jump hosts, or AWX/Ansible execution environments.

Example:
    python scripts/netbox_audit.py \
        --intended samples/intended.json \
        --actual samples/actual.json \
        --format markdown
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Finding:
    device: str
    category: str
    severity: str
    message: str


@dataclass
class AuditReport:
    devices_checked: int = 0
    findings: list[Finding] = field(default_factory=list)

    @property
    def compliant(self) -> bool:
        return not any(f.severity in {"HIGH", "CRITICAL"} for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "devices_checked": self.devices_checked,
            "compliant": self.compliant,
            "finding_count": len(self.findings),
            "findings": [f.__dict__ for f in self.findings],
        }

    def to_markdown(self) -> str:
        status = "PASS" if self.compliant else "FAIL"
        lines = [
            f"# Network Compliance & Drift Audit ({status})",
            "",
            f"- **Devices checked:** {self.devices_checked}",
            f"- **Total findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("All checked devices match intended NetBox state.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Device | Category | Severity | Finding |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for f in self.findings:
            lines.append(f"| `{f.device}` | {f.category} | **{f.severity}** | {f.message} |")
        return "\n".join(lines)


def audit_device(name: str, intended: dict[str, Any], actual: dict[str, Any] | None) -> list[Finding]:
    """Audit a single device snapshot against its NetBox intended state."""
    findings: list[Finding] = []

    if actual is None:
        return [
            Finding(
                device=name,
                category="reachability",
                severity="CRITICAL",
                message="No device snapshot collected; host may be unreachable.",
            )
        ]

    # 1. NTP compliance
    expected_ntp = set(intended.get("ntp_servers", []))
    actual_ntp = set(actual.get("ntp_servers", []))
    missing_ntp = sorted(expected_ntp - actual_ntp)
    if missing_ntp:
        findings.append(
            Finding(
                device=name,
                category="ntp",
                severity="MEDIUM",
                message=f"Missing NTP server(s): {', '.join(missing_ntp)}",
            )
        )

    # 2. SSH security baseline
    if intended.get("require_ssh_v2", True) and not actual.get("ssh_v2_enabled", False):
        findings.append(
            Finding(
                device=name,
                category="security",
                severity="HIGH",
                message="SSHv2 is not enforced on device.",
            )
        )

    # 3. BGP peer state
    actual_peers: dict[str, str] = actual.get("bgp_peers", {})
    for peer_ip in sorted(intended.get("bgp_peers", [])):
        state = actual_peers.get(peer_ip)
        if state is None:
            findings.append(
                Finding(
                    device=name,
                    category="bgp",
                    severity="HIGH",
                    message=f"Expected BGP neighbor {peer_ip} is missing.",
                )
            )
        elif state.lower() != "established":
            findings.append(
                Finding(
                    device=name,
                    category="bgp",
                    severity="CRITICAL",
                    message=f"BGP neighbor {peer_ip} is {state} (expected Established).",
                )
            )

    # 4. VLAN drift
    expected_vlans = {int(v) for v in intended.get("vlans", [])}
    actual_vlans = {int(v) for v in actual.get("vlans", [])}
    missing_vlans = sorted(expected_vlans - actual_vlans)
    if missing_vlans:
        vlan_list = ", ".join(str(v) for v in missing_vlans)
        findings.append(
            Finding(
                device=name,
                category="vlan",
                severity="HIGH",
                message=f"Missing required VLAN(s): {vlan_list}",
            )
        )

    return findings


def run_audit(intended_map: dict[str, dict[str, Any]], actual_map: dict[str, dict[str, Any]]) -> AuditReport:
    """Run drift detection across all intended NetBox devices."""
    report = AuditReport(devices_checked=len(intended_map))
    for device_name in sorted(intended_map):
        report.findings.extend(
            audit_device(device_name, intended_map[device_name], actual_map.get(device_name))
        )
    return report


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Audit device state against NetBox intended state.")
    parser.add_argument("--intended", required=True, type=Path, help="Path to NetBox intended JSON.")
    parser.add_argument("--actual", required=True, type=Path, help="Path to collected device state JSON.")
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    parser.add_argument(
        "--fail-on-drift",
        action="store_true",
        help="Exit with status 1 if any HIGH/CRITICAL finding is detected.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    intended = json.loads(args.intended.read_text(encoding="utf-8"))
    actual = json.loads(args.actual.read_text(encoding="utf-8"))
    report = run_audit(intended, actual)

    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(report.to_markdown())

    if args.fail_on_drift and not report.compliant:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
