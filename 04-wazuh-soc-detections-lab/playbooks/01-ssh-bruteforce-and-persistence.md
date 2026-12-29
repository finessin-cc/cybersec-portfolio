# SOC Playbook #01: SSH Brute Force & Crontab Persistence

- **Playbook ID:** `PB-001`
- **Target Platform:** Linux (Ubuntu Server, `systemd` / `journald`, `sshd`, `cron`)
- **SIEM:** Wazuh 4.x
- **Triggers:**
  - Rule `5712` — *sshd: brute force trying to get access to the system. Non existent user.* (Level 10)
  - Rule `5715` — *sshd: authentication success.* (Level 3) following `5712`
  - Rule `2832` — *Crontab entry changed.* (Level 5) following `5715` / `5501`
- **MITRE ATT&CK:** `T1110` (Brute Force), `T1078` (Valid Accounts), `T1053.003` (Scheduled Task/Job: Cron)
- **SLA:** Triage within 15 minutes if `5715` or `2832` correlates with `5712`

---

## 1. Triage & Initial Verification (5 minutes)

1. **Correlate by source IP and host:**
   - In Wazuh Threat Hunting, filter by `agent.name: "victim"` and look for events from the same source IP across a ±30 minute window around `5712`.
   - Check if `5712` was followed by `5715` (successful login) and `5501` (PAM session opened).
2. **Validate the source IP:**
   - Is the IP part of an approved internal network, vulnerability scanner, or admin bastion/VPN?
   - If external, check IP reputation (e.g., AbuseIPDB, VirusTotal) before escalation.
3. **Check for persistence indicators:**
   - Look for rule `2832` (*Crontab entry changed*) within 15–60 minutes after a suspicious `5715`.
   - Remember that built-in `2832` logs only report `REPLACE` — not the command payload. Host-level inspection is mandatory.

### False Positive Criteria
- Approved internal security scan or penetration test with an active ticket.
- Misconfigured monitoring/automation script repeatedly connecting with an expired SSH key.
- Scheduled maintenance performed by an authorized administrator from a known management IP.

---

## 2. Host Investigation (Linux CLI)

Run on the affected host (or via live response):

```bash
# Check active SSH sessions and recent logins
who
last -a -n 20
lastb -n 20  # Failed logins (requires root)

# Inspect crontab for the affected user (example: analyst)
sudo crontab -l -u analyst
ls -la /var/spool/cron/crontabs/ /etc/cron.*

# Check SSH authorized_keys for unauthorized entries
sudo cat /home/analyst/.ssh/authorized_keys<img width="1807" height="953" alt="1" src="https://github.com/user-attachments/assets/8e2c5390-be05-485d-b418-e38f0350506d" />

```
[Trigger: 5712 (L10) / 5715 / 2832]
               │
               ▼
   [Correlate IP & Host (±30m)]
               │
               ▼
     <False Positive? (Scan/VPN)>
       ├── Yes ──▶ [Close as FP]
       └── No
            │
            ▼
   <Login (5715) or Cron (2832)?>
     ├── No  ──▶ [Block IP / Rate-limit]
     └── Yes ──▶ [Host Triage: who, last, crontab -l, authorized_keys]
                        │
                        ▼
                 [Contain: Drop IP, pkill, Reset creds]
                        │
                        ▼
                 [Eradicate: Clean cron & payloads]
                        │
                        ▼
                 [Tune: SSH keys, auditd/FIM, correlation]
