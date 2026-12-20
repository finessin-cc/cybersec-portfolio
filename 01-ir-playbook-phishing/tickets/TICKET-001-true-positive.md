# TICKET-001: Credential Phishing Wave Leading to Mailbox Compromise

**Verdict:** True Positive · **Severity:** High (confirmed mailbox compromise with an inbox rule targeting financial keywords — potential BEC preparation) · **Status:** Closed (handed off to active Tier 2 / IR case `IR-2026-0412`; no open Tier 1 actions)  
**Source:** User report (phishing button) · **Reporter:** Finance Specialist (role, not name; **not** the user who clicked)

## Timeline (UTC)

| Time | Event |
| :--- | :--- |
| 09:04 | User A (Account A, separate from the reporter) clicked the phishing link in the email. |
| 09:07 | Anomalous sign-in to Account A from `203.0.113.42`. |
| 09:09 | Malicious inbox forwarding rule created via `New-InboxRule` (exact timestamp from Unified Audit Log). |
| 09:12 | Suspicious email reported by Finance Specialist via report-phishing button. |
| 09:15 | Analyst saved `.eml` with full headers and validated the message (`Validate the report`). |
| 09:21 | Threat Explorer search identified 14 recipients (9 delivered, 5 blocked/quarantined) over the last 7 days. |
| 09:25 | `UrlClickEvents` confirmed only Account A clicked the link; no attachments present. |
| 09:29 | Sign-in logs confirmed login from `203.0.113.42` (09:07) and rule creation (09:09) targeting `"invoice"` / `"wire"`. |
| 09:32 | Forwarding rule exported as evidence, then deleted; Account A password reset, sessions revoked, and escalated to Tier 2 / IR (containment continued without pausing). |
| 09:44 | 9 delivered emails soft-deleted, verified no legitimate mail included, then hard-deleted; IOCs blocked. |
| 10:05 | Account A scope completed (`MailItemsAccessed`, Sent Items, Unified Audit Log for M365, and Message Trace for forwarding window); reporter, affected users, and Finance team notified. Handed off to IR. |
| 10:35 | Post-revocation monitoring check (1-hour token window) completed; no further sign-ins from `203.0.113.42`. |

## Analysis

- **Validate the report:** Saved the original `.eml` with full headers to the ticket. Authentication checks returned **`SPF: pass`, `DKIM: pass`, `DMARC: pass`**, because the attacker registered and properly configured `vendor-portal.example.com`. However, domain-age checks showed the domain was **registered 3 days before the campaign** — authentication pass does not mean the message is safe. The `From` header (`billing@vendor-portal.example.com`) did not match `Reply-To` (`support@secure-update-login.example.com`). URL reputation and sandbox analysis confirmed the link leads to a credential-harvesting page mimicking a corporate login portal.
- **Identify recipients & check exposure:** Searched the last 7 days in Defender for Office 365 (Threat Explorer) by sender domain, subject, Message-ID, and URL. Out of 14 targeted mailboxes, **9 were delivered** (counted as exposed) and **5 were blocked/quarantined** (excluded from blast radius). Two Finance staff were among the exposed recipients.
- **Click & execution check:** Checked `UrlClickEvents` in Advanced Hunting and proxy logs for all 9 exposed recipients before contacting users. Only **Account A** clicked the link (at 09:04 UTC); no other clicks were recorded. No attachments were included, so EDR endpoint isolation was not triggered.
- **Account compromise & MFA check:** Reviewed Entra ID Sign-in and Audit logs after the click timestamp. The sign-in log shows the MFA requirement was satisfied by a claim in the token rather than a fresh prompt, and the session originated from a new IP (`203.0.113.42`) 3 minutes after the click. This is **consistent with AiTM session-token theft**, so full session revocation was applied, not only a password reset. No new MFA methods were registered.
- **Tenant-wide IOC hunt:** Searched Entra ID sign-in logs across the other 8 exposed recipients (including the two Finance staff) and the wider tenant for `203.0.113.42`. Result: **no other sign-ins from this IP, no other clicks.**
- **Forwarding rule & exfiltration check:** Identified a newly created inbox rule (`New-InboxRule` at **09:09 UTC**) redirecting messages containing `"invoice"` or `"wire"` to `archive@collector.example.com`. Checked Message Trace v2 for outbound/forwarded emails from Account A during the active rule window (**09:09–09:32 UTC**). Result: **0 emails were forwarded externally** before the rule was deleted; no personal or payment data left the mailbox (no DPO notification triggered at this stage).
- **Scope (email & M365):**
  - Reviewed Account A's Sent Items, `MailItemsAccessed` audit logs, and OAuth app consents: no outbound phishing emails were sent, and no malicious consents were found.
  - Reviewed **Unified Audit Log** for Account A between **09:07 UTC and session revocation (09:32 UTC)**: checked file access/downloads in SharePoint/OneDrive, Teams activity, and other M365 app sign-ins. Result: **no anomalous file downloads, Teams messages, or lateral app access observed.**
  - Monitored Account A for sign-ins **after revocation** (access tokens may live up to ~1 hour without CAE): **none observed.**

## Actions taken

1. **Preserve & remove persistence:** Exported/screenshotted the forwarding rule parameters (conditions, target address `archive@collector.example.com`, creation timestamp `09:09 UTC`) into the ticket as evidence, then deleted the rule.
2. **Account containment (prioritized before email purge):** Reset Account A's password and revoked all active refresh tokens/sessions (noting existing access tokens may remain valid for up to ~1 hour without Continuous Access Evaluation / CAE).
3. **Post-revocation monitoring:** Monitored Account A sign-in logs for the ~1-hour token lifetime window after revocation — no subsequent attacker activity occurred.
4. **Escalation:** Escalated Account A's confirmed compromise to Tier 2 / IR (`IR-2026-0412`) immediately **and continued** with email containment in parallel.
5. **Email containment:** Soft-deleted all 9 delivered copies from exposed inboxes, verified that the verdict was confirmed and no legitimate correspondence was included, then performed a **hard delete** so users cannot restore the messages.
6. **Blocking:**
   - **Tenant Allow/Block List (email IOCs):** Blocked sender domain (`vendor-portal.example.com`), `Reply-To` / forwarding domain (`secure-update-login.example.com`, `collector.example.com`), and phishing URL (`https://secure-update-login.example.com/auth`). *(No file hash applicable as there was no attachment; sender IPs skipped in email block list as they rotate frequently.)*
   - **Conditional Access / Named Location:** Blocked attacker sign-in IP `203.0.113.42` for authentication attempts *(limited value: attackers rotate infrastructure; main control was session revocation).*
7. **Communication & closure:** Notified the reporter (with feedback) and the other 8 affected users. Alerted the Finance team to watch for any BEC or unusual invoice/wire attempts. Handed off full timeline, evidence, and IOCs to Tier 2 / IR.

## IOCs

- **Sender address / domain:** `billing@vendor-portal.example.com` (`vendor-portal.example.com`)
- **Reply-To address / domain:** `support@secure-update-login.example.com` (`secure-update-login.example.com`)
- **Phishing URL:** `https://secure-update-login.example.com/auth`
- **Forwarding destination:** `archive@collector.example.com` (`collector.example.com`)
- **Attacker sign-in IP (RFC 5737 test range):** `203.0.113.42`
- **Attachment hash:** N/A (no attachment)

## Playbook path

1. `Validate the report` → Confirmed malicious (link)
2. `Identify recipients & check exposure` → 9 delivered, 1 clicked (Account A), no attachment execution
3. `Contain the account` *(shared step)* → Password reset + session revocation + rule removed + Escalated to Tier 2 / IR
4. `Return (Phishing)` → `Contain the email` (soft delete → verify → hard delete + block IOCs)
5. `Document & close` → Timeline, IOCs, user/Finance notifications, handed off to `IR-2026-0412`

## Lessons learned

- **Strengthen MFA against AiTM:** Standard MFA did not stop the attacker from replaying a stolen session token. Evaluate phishing-resistant MFA (FIDO2 / passkeys) and enable Continuous Access Evaluation (CAE) so revoked tokens expire immediately rather than living up to ~1 hour.
- **Detection engineering (bridge to Day 2 / Sigma rules):** An external inbox forwarding rule targeting financial keywords (`"invoice"`, `"wire"`) was the strongest post-compromise signal here. This is a prime candidate for a dedicated Sigma detection rule in `02-sigma-detection-rules/` targeting specific audit operations: `New-InboxRule`, `Set-InboxRule`, `UpdateInboxRules`, and `Set-Mailbox` with `ForwardingSmtpAddress`.
- **User awareness:** Remind Finance and high-risk staff to verify unexpected billing notifications and avoid entering credentials after clicking email links, even when the login page looks familiar.
