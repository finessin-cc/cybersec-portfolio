# Wazuh SOC Detections Lab

A home SOC lab where I simulate attacks on a Linux host, investigate the alerts in Wazuh, write incident reports and improve the detection logic.

## Key result

Reading `/etc/shadow` with `sudo` raised only a **Level 3** alert with the built-in rule `5402`. My custom rule `100002` raised the same activity to **Level 12**. See [Case 03](incidents/03-custom-rules-local-xml.md).

## Cases

| Case | MITRE ATT&CK | Wazuh rules | Verdict |
| :--- | :--- | :--- | :--- |
| [01. SSH brute force, login and cron change](incidents/01-ssh-bruteforce-persistence.md) | T1110, T1078, T1053.003 | 5712, 5715, 5501, 2832 | True Positive (simulated) |
| [02. Sensitive file access via sudo](incidents/02-privilege-escalation-sudo.md) | T1003.008, T1548.003 | 5402 | True Positive (simulated) |
| [03. Custom detection rules](incidents/03-custom-rules-local-xml.md) | T1003.008, T1548.003, T1059 | 100002, 100003 | 100002 v1.0 validated |

**Playbook:** [PB-001: SSH Brute Force and Crontab Persistence](playbooks/)
**Rules:** [rules/local_rules.xml](rules/local_rules.xml)

## Lab architecture

```mermaid
flowchart LR
    subgraph HOST["Ubuntu host (KVM / virt-manager)"]
        ATT["Attacker: host terminal"]
        SIEM["Wazuh single-node (Docker)"]
        subgraph VM["victim VM: Ubuntu 24.04.3"]
            AGENT["Wazuh agent 4.14.1"]
        end
    end
    ATT -- "SSH over virbr0" --> VM
    AGENT -- "logs and events" --> SIEM
```

**Telemetry:** journald / sshd / sudo / cron logs, auditd, File Integrity Monitoring, Security Configuration Assessment, vulnerability detection.

All activity was performed in an isolated lab network on machines I own.

## Skills demonstrated

Alert triage, log analysis, incident reporting, MITRE ATT&CK mapping, Wazuh custom rules (XML, PCRE2), false positive analysis, incident response playbooks, Linux.

## Next steps

- Re-validate rules v1.1 and capture a live `100003` alert.
- Add a correlation rule for a successful login or cron change after brute force.
- Add Suricata for network telemetry.
