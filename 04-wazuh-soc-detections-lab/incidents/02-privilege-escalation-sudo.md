# Incident Report #02: Privilege Escalation via `sudo` and Sensitive File Access

- **Date:** December 29, 2026
- **Target Host / Agent:** `victim` (`192.168.122.186`, Ubuntu 24.04.3 LTS)
- **Account / Escalation Path:** `analyst` → `root` (`pts/0`, `/home/analyst`)
- **Executed Command:** `/usr/bin/head -n 3 /etc/shadow`
- **SIEM:** Wazuh 4.x (single-node Docker deployment)
- **Rule Triggered:** `5402` — *Successful sudo to ROOT executed.* (Level 3)
- **MITRE ATT&CK Mapping:**
  - `T1548.003` — Abuse Elevation Control Mechanism: Sudo and Sudo Caching (*Privilege Escalation, Defense Evasion*)

---

## 1. Executive Summary

On December 29, 2026 at 20:28:05 CET (19:28:04 UTC), user `analyst` executed a `sudo` command on `victim` to read the first three lines of `/etc/shadow` as `root`. Wazuh detected the event under rule `5402` (`T1548.003`) and noted in `decoder.ftscomment` that this was the first time the user executed `sudo`. Although the activity targeted sensitive credential material, the default rule severity remained low (Level 3).

---

## 2. Event Details

| Field | Value |
| :--- | :--- |
| **Timestamp (CET / UTC+1)** | Dec 29, 2026 @ 20:28:05.872 |
| **Log Timestamp (UTC)** | Dec 29 19:28:04 |
| **Agent** | `victim` (`192.168.122.186`) |
| **Source / Target User** | `analyst` → `root` |
| **TTY / PWD** | `pts/0` / `/home/analyst` |
| **Command** | `/usr/bin/head -n 3 /etc/shadow` |
| **Rule ID / Level** | `5402` / `3` |
| **MITRE ATT&CK** | `T1548.003` (Privilege Escalation, Defense Evasion) |
| **FTS Note** | First time user executed the sudo command |

---

## 3. Evidence & Raw Log

- **Raw log (`full_log`):**
  ```text
  Dec 29 19:28:04 victim sudo[2232]:  analyst : TTY=pts/0 ; PWD=/home/analyst ; USER=root ; COMMAND=/usr/bin/head -n 3 /etc/shadow
<img width="1864" height="927" alt="Screenshot from 2026-12-29 20-29-18" src="https://github.com/user-attachments/assets/227e4aee-e8b1-4401-a3b9-115d20088ea0" />
<img width="1864" height="927" alt="Screenshot from 2026-12-29 20-29-48" src="https://github.com/user-attachments/assets/d0a63d81-71ac-427b-a652-61650c600d1c" />
<img width="1864" height="927" alt="Screenshot from 2026-12-29 20-29-59" src="https://github.com/user-attachments/assets/30854e6b-92a9-4835-82a2-01fdd3d08185" />

## 4. Detection Gap & Analysis
Low default severity on sensitive targets: Rule 5402 fires at Level 3 regardless of whether the command is routine maintenance (e.g., apt update) or access to high-value files such as /etc/shadow.

Risk of alert fatigue / missed triage: In high-volume environments, Level 3 sudo alerts are often deprioritized, creating a blind spot for credential access attempts.

## 5. Remediation & Next Steps
Restrict sudoers privileges: Limit analyst to explicitly required commands and avoid broad NOPASSWD rules.

Protect /etc/shadow: Verify permissions (640, root:shadow) and monitor access via auditd watch rules.

Custom SIEM detection (Case 03): Add a local Wazuh rule (local_rules.xml) that elevates severity (e.g., Level 12) when 5402 or sudo logs reference /etc/shadow or /etc/sudoers.
