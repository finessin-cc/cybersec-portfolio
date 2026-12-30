# Incident Report #01: SSH Brute Force to Initial Access and Crontab Persistence

- **Date:** December 29, 2026
- **Target Host / Agent:** `victim` (`192.168.122.186`, Ubuntu 24.04.3 LTS)
- **Source IP:** `192.168.ххх.х` (KVM host in isolated lab network)
- **Compromised Account (simulated):** `analyst` (following failed attempts against non-existent user `fakeuser`)
- **SIEM:** Wazuh 4.x (single-node Docker deployment)
- **Overall Severity:** High (chained intrusion scenario)
- **MITRE ATT&CK Mapping:**
  - `T1110` — Brute Force (*Credential Access*)
  - `T1078` — Valid Accounts (*Initial Access*)
  - `T1053.003` — Scheduled Task/Job: Cron (*Persistence*)

---
<img width="1807" height="953" alt="1 (1)" src="https://github.com/user-attachments/assets/92ea5dc3-ca1c-4ff7-a465-871a58eb645d" />

## 1. Executive Summary

A multi-stage intrusion sequence was simulated and detected against the `victim` VM. Repeated SSH authentication failures targeting the non-existent user `fakeuser` from `192.168.ххх.х triggered Wazuh correlation rule `5712` (Level 10, `T1110`). Approximately 15 minutes later, a successful SSH login (`5715`, Level 3) and PAM session open (`5501`, Level 3) were recorded, followed ~1.5 minutes later by a user crontab modification (`2832`, Level 5) under `analyst`.

---

## 2. Timeline of Events

> **Timezone note:** Wazuh Threat Hunting displays timestamps in the analyst's local timezone (CET / UTC+1), whereas raw `journald` entries in the screenshots appear in UTC.

| Local Time (CET / UTC+1) | Log Time (UTC) | Rule ID | Level | Description & Context |
| :--- | :--- | :---: | :---: | :--- |
| 19:16:28 | 18:16:27 | `5712` | 10 | `sshd: brute force trying to get access to the system. Non existent user.` (frequency: 8, `T1110`) |
| 19:31:48 | — | `5715` | 3 | `sshd: authentication success.` |
| 19:31:48 | — | `5501` | 3 | `PAM: Login session opened.` |
| 19:33:11 | 18:33:10 | `2832` | 5 | `Crontab entry changed.` (`(analyst) REPLACE (analyst)`) |

---

## 3. Investigation & Evidence

### 3.1. SSH Brute Force (`5712`)

<img width="1807" height="953" alt="Rule5712-1" src="https://github.com/user-attachments/assets/8e46e01d-fbb1-4cb9-a5f7-0bd9e60cc350" />
<img width="1807" height="953" alt="Rule 5712-2" src="https://github.com/user-attachments/assets/d7924822-d77c-437e-8dbf-137a9a6b6649" />
Correlation rule `5712` grouped 8 failed authentication attempts targeting `fakeuser` from `192.168.122.1`, with `previous_output` preserving the preceding `Failed password` and disconnect entries.

- **Raw log sample:**
  ```text
  Dec 29 18:16:27 victim sshd[1687]: Failed password for invalid user fakeuser from 192.168.122.1 port 57732 ssh2

<img width="1864" height="927" alt="timeline_ssh_cron" src="https://github.com/user-attachments/assets/a8ee1844-5439-4df1-9712-44258e0a2247" />
<img width="1864" height="927" alt="crontab_rule_2832" src="https://github.com/user-attachments/assets/f1311a5b-d7b6-4c0f-9497-f35fe60d4d90" />

Evidence (alert details & MITRE ATT&CK mapping):

3.2. Initial Access & Cron Persistence (5715, 5501, 2832)
An authenticated SSH session was established (5715 + 5501), followed by crontab - replacing the analyst job table (2832).

Raw log sample:

Plaintext
Dec 29 18:33:10 victim crontab[1837]: (analyst) REPLACE (analyst)
Evidence (Threat Hunting timeline & crontab alert details):

## 4. Indicators & Detection Gaps
Indicators (Lab): 192.168.122.1 (source IP), 192.168.122.186 (target host), analyst (account with modified crontab).

Visibility Gap 1 — Missing command payload: Built-in rule 2832 logs only report REPLACE, not the exact cron entry added. Full verification requires host inspection (crontab -l) or File Integrity Monitoring (FIM) / auditd.

Visibility Gap 2 — Low standalone severity & missing MITRE tag: Rule 2832 defaults to Level 5 without T1053.003 enrichment in this view, making it easy to miss in high-volume environments.

## 5. Remediation & Hardening
Harden SSH: Disable password authentication (PasswordAuthentication no), enforce key-based auth, and disable direct root login (PermitRootLogin no).

Throttle brute force: Deploy fail2ban or firewall rate-limiting on 22/tcp.

Add correlation: Create a custom Wazuh rule/correlation that elevates severity when 5715 or 2832 follows 5712 within a short time window.

Lab cleanup: Remove the test cron entry (crontab -r or edit via crontab -e) after validation.
