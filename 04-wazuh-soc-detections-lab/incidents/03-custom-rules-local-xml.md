# Detection Engineering Report #03: Custom Wazuh Rules

| Field | Value |
| :--- | :--- |
| **Date** | December 29, 2026 |
| **Target / Agent** | `victim` (`192.168.122.186`, Ubuntu 24.04.3 LTS) |
| **SIEM** | Wazuh 4.x (single-node Docker) |
| **Rules file** | [rules/local_rules.xml](../rules/local_rules.xml) (on the manager: `/var/ossec/etc/rules/local_rules.xml`) |
| **Custom rules** | `100002` (Level 12), `100003` (Level 10) |

**MITRE ATT&CK:** `T1003.008`, `T1548.003`, `T1059`

## 1. Problem

In [Case 02](02-privilege-escalation-sudo.md), reading `/etc/shadow` with `sudo` raised only the built-in rule `5402` at Level 3.

## 2. Solution

| Rule | Detects | Level |
| :--- | :--- | :---: |
| `100002` | `sudo` command referencing `/etc/shadow`, `/etc/gshadow` or `/etc/sudoers` | 12 |
| `100003` | `sudo` execution of a binary located in `/tmp/`, `/var/tmp/` or `/dev/shm/` | 10 |

Both are child rules of `5402` and `5403` (first time a user runs `sudo`), so a user's first command should not bypass them.

## 3. Validation

### Before and after (rules v1.0)

| | Rule | Level |
| :--- | :---: | :---: |
| Before | `5402` | 3 |
| After | `100002` | 12 |

Test command, run as `analyst`:

```bash
sudo /usr/bin/head -n 1 /etc/shadow
```

Alert time: Dec 29, 2026 @ 20:38:04.066 CET (19:38:03 UTC), `rule.mail: true`.

```text
Dec 29 19:38:03 victim sudo[2357]:  analyst : TTY=pts/0 ; PWD=/home/analyst ; USER=root ; COMMAND=/usr/bin/head -n 1 /etc/shadow
```

![Rule 100002 validation 1](https://github.com/user-attachments/assets/b1c5c560-b34c-4aa9-b4c4-88344e3d9ecb)

![Rule 100002 validation 2](https://github.com/user-attachments/assets/236aa097-4b14-40dc-8c28-7e476cf37f13)

### Test status for the current rules (v1.1)

Version 1.0 had only `5402` as parent and an unanchored temporary path pattern. The current version has **not been re-validated yet**.

| Test | Command | Expected | Status |
| :--- | :--- | :--- | :--- |
| Sensitive file | `sudo head -n 1 /etc/shadow` | `100002` | Pending |
| Temporary path | `cp /usr/bin/id /tmp/idtest && sudo /tmp/idtest` | `100003` | Pending |
| Negative: routine command | `sudo apt update` | no custom alert | Pending |
| Negative: `/tmp` only as argument | `sudo touch /tmp/note` | no custom alert | Pending |

## 4. False Positives and Tuning

- `100002` also matches backups such as `/etc/shadow-` and legitimate administration (`visudo -f /etc/sudoers.d/...`). Exclude only specific, approved users and commands.
- `100003` may fire for installers that run from `/tmp`. Check the parent activity and file hash before allowlisting.

## 5. Known Bypasses

- `sudo -i` followed by `cat /etc/shadow`: only the shell start is logged by `sudo`.
- Wildcards: `sudo cat /etc/sh*dow`.
- Relative paths: `cd /etc && sudo cat shadow`.
- Script interpreters: `sudo bash /tmp/script.sh` does not start with a temporary path.

**Mitigation:** add auditd file watches and `execve` rules, so detection does not depend only on the `sudo` command line.
