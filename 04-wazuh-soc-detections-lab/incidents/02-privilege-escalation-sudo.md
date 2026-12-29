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
