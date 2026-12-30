# Network Automation using Ansible, NetBox & Python

Production-style reference playbooks, Jinja2 configuration templates, NetBox dynamic inventory integration, and Python compliance/drift auditing for multi-vendor enterprise and data-center networks (**Cisco ASR / Nexus 9k, Juniper MX, FortiGate**).

> **Note:** These are sanitized **lab/reference automation templates** modeling real-world enterprise and ISP/multi-DC patterns. All IP addresses use RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and credentials are referenced exclusively via environment variables / Ansible Vault.

---

## Architecture

```mermaid
flowchart LR
    NB["NetBox (Source of Truth)"] -->|Dynamic Inventory / REST API| ANS["Ansible Controller"]
    VAR["group_vars + Jinja2 Templates"] --> ANS
    ANS -->|SSH / NETCONF / REST API| ASR["Cisco ASR (IOS-XE)"]
    ANS -->|NX-API / SSH| NX["Cisco Nexus 9k (NX-OS)"]
    ANS -->|NETCONF| JUN["Juniper MX (Junos)"]
    ANS -->|REST API| FG["FortiGate Firewalls"]
    ANS -->|Backups & Facts JSON| PY["Python Drift Audit (netbox_audit.py)"]
    NB -->|Intended State| PY
    PY --> RPT["Compliance Report (JSON / Markdown)"]
```

---

## What's Included

| Path | Purpose |
| :--- | :--- |
| `inventory/hosts.yml` | Lab/reference multi-vendor inventory (`cisco_ios`, `cisco_nxos`, `juniper_mx`, `fortigate`) |
| `inventory/netbox_inventory.yml` | Dynamic inventory plugin config pulling devices, roles, and sites from NetBox |
| `inventory/group_vars/` | Centralized BGP/OSPF, NTP, syslog, VLAN, and security baseline variables |
| `playbooks/01_backup_configs.yml` | Multi-vendor running configuration backups with timestamped filenames |
| `playbooks/02_baseline_hardening.yml` | Idempotent NTP, syslog, SNMPv3, and banner/SSH baseline enforcement |
| `playbooks/03_bgp_ospf_provision.yml` | Template-driven BGP peering and OSPF routing provisioning |
| `playbooks/04_vlan_provisioning.yml` | Standardized VLAN creation and L2/L3 verification on Cisco Nexus 9k |
| `playbooks/05_health_check.yml` | Pre/post-change verification (BGP peers, OSPF adjacencies, interface errors) |
| `templates/*.j2` | Jinja2 templates for Cisco IOS-XE, Cisco NX-OS, and Juniper Junos |
| `scripts/netbox_audit.py` | Zero-dependency Python CLI auditing live device snapshots against NetBox intended state |
| `tests/test_netbox_audit.py` | Automated unit test suite covering compliance checks and drift reporting |
| `.github/workflows/ci.yml` | GitHub Actions CI verifying Python tests, YAML syntax, and Jinja2 template parsing |

---

## Quick Start

### 1. Install Dependencies

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
ansible-galaxy collection install -r requirements.yml
```

### 2. Configure Credentials (Never Commit Secrets)

```bash
export NETBOX_API="https://netbox.example.com"
export NETBOX_TOKEN="your-netbox-token"
export NET_USER="netops"
export NET_PASS="your-device-password"
export FORTIGATE_TOKEN="your-fortigate-api-token"
```

### 3. Run Playbooks (Check Mode First!)

```bash
# Dry-run baseline hardening against all lab routers/switches
ansible-playbook playbooks/02_baseline_hardening.yml --check --diff

# Back up all multi-vendor running configs
ansible-playbook playbooks/01_backup_configs.yml

# Provision BGP/OSPF using NetBox dynamic inventory
ansible-playbook -i inventory/netbox_inventory.yml playbooks/03_bgp_ospf_provision.yml --check --diff

# Post-change health check
ansible-playbook playbooks/05_health_check.yml
```

### 4. Run Python Drift Audit & Tests

```bash
python -m unittest discover -s tests -v
python scripts/netbox_audit.py --intended samples/intended.json --actual samples/actual.json --format markdown
```

---

## Key Engineering Practices

- **Idempotency & Check Mode:** Playbooks are designed to run safely with `--check --diff` before change windows.
- **Secret Hygiene:** Zero hardcoded credentials; environment variables / Ansible Vault only.
- **CI Validation:** Every push runs unit tests and syntax checks for YAML and Jinja2 templates in GitHub Actions.
- **Multi-Vendor Coverage:** Uses official Ansible collections (`cisco.ios`, `cisco.nxos`, `junipernetworks.junos`, `fortinet.fortios`, `netbox.netbox`).
