# Incident Report #02: Sensitive Credential File Access via `sudo`

| Field | Value |
| :--- | :--- |
| **Timestamp (CET)** | Dec 29, 2026 @ 20:28:05.872 |
| **Log timestamp (UTC)** | Dec 29 19:28:04 |
| **Target / Agent** | `victim` (`192.168.122.186`, Ubuntu 24.04.3 LTS) |
| **User** | `analyst` to `root` |
| **TTY / PWD** | `pts/0` / `/home/analyst` |
| **Command** | `/usr/bin/head -n 3 /etc/shadow` |
| **Rule / Level** | `5402` *Successful sudo to ROOT executed* / 3 |
| **Verdict** | True Positive (simulated activity) |

**MITRE ATT&CK:** `T1003.008` OS Credential Dumping: /etc/passwd and /etc/shadow, `T1548.003` Sudo and Sudo Caching

## 1. Executive Summary

User `analyst` used `sudo` to read the first three lines of `/etc/shadow` as `root`. Wazuh detected it with rule `5402`. The file holds password hashes, but the alert severity was only Level 3.

> **Context:** `analyst` already had `sudo` rights, so no vulnerability was exploited. The risk is the misuse of legitimate privileges to access credential material.

## 2. Evidence

```text
Dec 29 19:28:04 victim sudo[2232]:  analyst : TTY=pts/0 ; PWD=/home/analyst ; USER=root ; COMMAND=/usr/bin/head -n 3 /etc/shadow
```

![Wazuh evidence 1](https://github.com/user-attachments/assets/227e4aee-e8b1-4401-a3b9-115d20088ea0)

![Wazuh evidence 2](https://github.com/user-attachments/assets/d0a63d81-71ac-427b-a652-61650c600d1c)

![Wazuh evidence 3](https://github.com/user-attachments/assets/30854e6b-92a9-4835-82a2-01fdd3d08185)

## 3. Analysis

**What would make this benign:** an authorized administrator performing a documented task, such as an account audit, with a change ticket.

**What would make it malicious:** access right after a suspicious login, by a user with no administrative duties, or followed by copying or transferring the data.

**Detection gap:** rule `5402` is Level 3 for both routine maintenance (for example `apt update`) and access to `/etc/shadow`. In a busy SOC this is likely to be missed.

## 4. Recommendations

1. Limit `analyst` to the required `sudo` commands and avoid broad `NOPASSWD` rules.
2. Verify `/etc/shadow` permissions (`640`, `root:shadow`) and review auditd watch alerts for it.
3. Raise severity for sensitive files with a custom rule: see [Case 03](03-custom-rules-local-xml.md).
