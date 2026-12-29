# SOC Home Lab — Wazuh SIEM & Linux Investigations

A hands-on home lab demonstrating practical SOC analyst workflows using **Wazuh SIEM**, **auditd**, and an isolated **Ubuntu Server** virtual machine. This repository documents simulated attacks, log analysis, MITRE ATT&CK mapping, detection gaps, and remediation steps.

---

## Lab Architecture

| Component | Details |
| :--- | :--- |
| **Host OS** | Ubuntu (KVM / `virt-manager`, 7.7 GB RAM, 233 GB SSD) |
| **SIEM** | Wazuh 4.x (single-node Docker deployment on host) |
| **Target VM (`victim`)** | Ubuntu Server 24.04.3 LTS (`192.168.122.186`) |
| **Telemetry** | `wazuh-agent`, `journald` / `sshd`, `cron`, `auditd` |
| **Attacker Source (Lab)** | Host machine (`192.168.122.1`) inside isolated NAT network |

---
