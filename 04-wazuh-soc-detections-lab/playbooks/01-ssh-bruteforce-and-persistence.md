# SOC Playbook PB-001: SSH Brute Force and Crontab Persistence

| Field | Value |
| :--- | :--- |
| **Platform** | Ubuntu Server (`systemd` / `journald`, `sshd`, `cron`) |
| **SIEM** | Wazuh 4.x |
| **MITRE ATT&CK** | `T1110`, `T1078`, `T1053.003` |
| **SLA** | Triage within 15 minutes if `5715` or `2832` correlates with `5712` |

## Triggers

| Rule | Level | Meaning |
| :---: | :---: | :--- |
| `5712` | 10 | SSH brute force, non-existent user |
| `5715` | 3 | SSH authentication success (after `5712`) |
| `2832` | 5 | Crontab entry changed (after a login) |

## Decision Flow

```mermaid
flowchart TD
    A["Alert: 5712, 5715 or 2832"] --> B["Correlate source IP and host, plus or minus 30 min"]
    B --> C{"Approved scan or admin activity?"}
    C -- Yes --> D["Close as False Positive"]
    C -- No --> E{"Successful login or cron change?"}
    E -- No --> F["Block or rate-limit source IP, then monitor"]
    E -- Yes --> G["Escalate and triage host"]
    G --> H["Preserve evidence"]
    H --> I["Contain"]
    I --> J["Eradicate"]
    J --> K["Recover and tune detections"]
```

## 1. Triage (first 5 minutes)

1. In Threat Hunting, filter by `agent.name: "victim"` and review events within 30 minutes of the trigger.
2. Check whether `5712` was followed by `5715` and `5501` from the same source IP.
3. Check whether the IP belongs to an approved network, scanner or admin VPN. For external IPs, check reputation (AbuseIPDB, VirusTotal).
4. Look for `2832` within 60 minutes after a suspicious login.

**False Positive criteria** (must be confirmed, not assumed):

- Approved security scan or penetration test with an active ticket.
- Automation repeatedly connecting with an expired key.
- Scheduled maintenance from a known management IP.

## 2. Escalation

Escalate to Tier 2 / Incident Response immediately if any of these is true:

- A successful login follows the brute force from the same source.
- A cron entry, SSH key or user account was added without approval.
- A privileged account or more than one host is involved.

Include: timeline, source IP, account, affected host, rule IDs, raw logs, actions taken.

## 3. Host Investigation

Collect evidence **before** changing anything.

```bash
who
last -a -n 20
sudo lastb -n 20
sudo journalctl -u ssh --since "2 hours ago"
sudo crontab -l -u analyst
sudo ls -la /var/spool/cron/crontabs/ /etc/cron.*
sudo cat /home/analyst/.ssh/authorized_keys
ps -u analyst -f
sudo ss -tunap
```

Save a copy of the crontab:

```bash
sudo crontab -l -u analyst | sudo tee /root/evidence_crontab_analyst.txt
```

## 4. Containment

Replace `<SOURCE_IP>` and `analyst` with the real values. Make sure you do not block your own management address.

```bash
sudo iptables -I INPUT -s <SOURCE_IP> -j DROP
sudo usermod --lock --expiredate 1 analyst
sudo pkill -KILL -u analyst
```

## 5. Eradication

- Remove only the malicious cron lines (`sudo crontab -e -u analyst`).
- Remove unknown SSH keys, files and accounts.
- Record the hash of any payload before deleting it (`sha256sum <file>`).

## 6. Recovery

1. Set a new password and issue new SSH keys.
2. Re-enable the account: `sudo usermod --unlock --expiredate "" analyst`.
3. Disable SSH password authentication.
4. Monitor the host and account for 72 hours.
5. Rebuild the host if root compromise cannot be ruled out.

## 7. Lessons Learned

- Add a correlation rule: `5712` followed by `5715` or `2832`.
- Monitor cron directories with FIM or auditd to capture the changed content.
- Document the root cause and close the ticket with a final verdict.

![Lab screenshot](https://github.com/user-attachments/assets/8e2c5390-be05-485d-b418-e38f0350506d)
