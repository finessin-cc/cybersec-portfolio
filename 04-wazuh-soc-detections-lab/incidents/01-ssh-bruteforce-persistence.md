# Incident Report #01: SSH Brute Force, Valid Account Login and Crontab Change

| Field | Value |
| :--- | :--- |
| **Date** | December 29, 2026 |
| **Target / Agent** | `victim` (`192.168.122.186`, Ubuntu 24.04.3 LTS) |
| **Source IP (brute force)** | `192.168.122.1` (KVM host, isolated lab network) |
| **Account with modified crontab** | `analyst` |
| **SIEM** | Wazuh 4.x (single-node Docker) |
| **Severity** | High (chained intrusion scenario) |
| **Verdict** | True Positive (simulated attack) |

**MITRE ATT&CK:** `T1110` Brute Force, `T1078` Valid Accounts, `T1053.003` Scheduled Task/Job: Cron

## 1. Executive Summary

I simulated a multi-stage intrusion against the `victim` VM. Repeated SSH failures for the non-existent user `fakeuser` triggered rule `5712` (Level 10). About 15 minutes later an SSH login succeeded (`5715`, `5501`), and about 1.5 minutes after that the crontab of `analyst` was changed (`2832`).

> **Scope note:** the brute force targeted a non-existent user and did not obtain any password. The login to `analyst` was simulated with known credentials, representing an attacker who already holds a valid password.

## 2. Timeline

Wazuh shows local time (CET, UTC+1). Raw logs are in UTC.

| Local time (CET) | Log time (UTC) | Rule | Level | Event |
| :--- | :--- | :---: | :---: | :--- |
| 19:16:28 | 18:16:27 | `5712` | 10 | SSH brute force, non-existent user (frequency 8) |
| 19:31:48 | n/a | `5715` | 3 | SSH authentication success |
| 19:31:48 | n/a | `5501` | 3 | PAM login session opened |
| 19:33:11 | 18:33:10 | `2832` | 5 | Crontab entry changed: `(analyst) REPLACE (analyst)` |

![Overview](https://github.com/user-attachments/assets/92ea5dc3-ca1c-4ff7-a465-871a58eb645d)

## 3. Investigation and Evidence

### 3.1 SSH brute force (rule 5712)

The correlation rule grouped failed authentication attempts for `fakeuser` from `192.168.122.1`. The `previous_output` field keeps the preceding `Failed password` and disconnect entries.

```text
Dec 29 18:16:27 victim sshd[1687]: Failed password for invalid user fakeuser from 192.168.122.1 port 57732 ssh2
```

![Rule 5712 alert](https://github.com/user-attachments/assets/8e46e01d-fbb1-4cb9-a5f7-0bd9e60cc350)

![Rule 5712 details](https://github.com/user-attachments/assets/d7924822-d77c-437e-8dbf-137a9a6b6649)

### 3.2 Login and crontab change (rules 5715, 5501, 2832)

An SSH session was opened, followed by a replacement of the `analyst` crontab.

```text
Dec 29 18:33:10 victim crontab[1837]: (analyst) REPLACE (analyst)
```

![Threat Hunting timeline](https://github.com/user-attachments/assets/a8ee1844-5439-4df1-9712-44258e0a2247)

![Rule 2832 details](https://github.com/user-attachments/assets/f1311a5b-d7b6-4c0f-9497-f35fe60d4d90)

## 4. Indicators

| Type | Value |
| :--- | :--- |
| Source IP | `192.168.122.1` |
| Target host | `192.168.122.186` |
| Account | `analyst` |
| Targeted username | `fakeuser` |

## 5. Detection Gaps and Limitations

- **No cron payload:** rule `2832` reports only `REPLACE`, not the added entry. It must be checked on the host (`sudo crontab -l -u analyst`) or through FIM / auditd.
- **Low severity:** `2832` is Level 5 and showed no `T1053.003` tag, so it is easy to miss.
- **Login attribution:** this report does not record the source IP of the `5715` event, so the link between the brute force and the login rests on the simulation design and timing.

## 6. Recommendations

1. Disable SSH password authentication and direct root login (`PasswordAuthentication no`, `PermitRootLogin no`).
2. Deploy `fail2ban` or rate limiting on port 22.
3. Add a correlation rule that raises severity when `5715` or `2832` follows `5712`.
4. Lab cleanup: remove the test cron entry after validation.

Response steps: see [PB-001](../playbooks/).
