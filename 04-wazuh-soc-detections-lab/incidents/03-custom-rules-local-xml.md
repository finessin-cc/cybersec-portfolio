# Detection Engineering Report #03: Custom Wazuh Rules in `local_rules.xml`

- **Date:** December 29, 2026
- **Target Host / Agent:** `victim` (`192.168.122.186`, Ubuntu 24.04.3 LTS)
- **SIEM:** Wazuh 4.x (single-node Docker deployment)
- **Rules File:** `rules/local_rules.xml` (`/var/ossec/etc/rules/local_rules.xml`)
- **Base Rule:** `5402` (*Successful sudo to ROOT executed.*, Level 3)
- **Custom Rules Added:** `100002` (Level 12), `100003` (Level 10)
- **MITRE ATT&CK Mapping:**
  - `T1003` — OS Credential Dumping (*Credential Access*)
  - `T1059` — Command and Scripting Interpreter (*Execution*)
  - `T1548` — Abuse Elevation Control Mechanism (*Privilege Escalation, Defense Evasion*)

---

## 1. Executive Summary

Following Case 02, where `sudo` access to `/etc/shadow` triggered built-in rule `5402` at Level 3, custom detection rules were deployed to `local_rules.xml`. Rule `100002` elevates severity to Level 12 and maps `T1003` / `T1548` when `sudo` commands reference sensitive credential or privilege files (`/etc/shadow`, `/etc/sudoers`, `/etc/gshadow`). Live validation with `sudo /usr/bin/head -n 1 /etc/shadow` confirmed the alert fired as expected (`rule.mail: true`). A companion rule (`100003`, Level 10) was also added to detect `sudo` execution from `/tmp/` or `/dev/shm/`.

---

## 2. Custom Rules Configuration (`rules/local_rules.xml`)

```xml
<group name="local,syslog,sudo,">
  <rule id="100002" level="12">
    <if_sid>5402</if_sid>
    <field name="command" type="pcre2">(/etc/shadow|/etc/sudoers|/etc/gshadow)</field>
    <description>Custom Alert: sudo access to sensitive file</description>
    <mitre>
      <id>T1003</id>
      <id>T1548</id>
    </mitre>
    <group>credential_access,privilege_escalation,</group>
  </rule>
  <rule id="100003" level="10">
    <if_sid>5402</if_sid>
    <field name="command" type="pcre2">(/tmp/|/dev/shm/)</field>
    <description>Custom Alert: sudo execution from temporary path</description>
    <mitre>
      <id>T1059</id>
      <id>T1548</id>
    </mitre>
    <group>execution,suspicious_activity,</group>
  </rule>
</group>
