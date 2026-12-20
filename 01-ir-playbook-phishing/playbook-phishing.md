# Branch: Phishing

Part of the [IR Playbook: Phishing & BEC Investigation](playbook.md).
Entered from *Validate the report* when a link or attachment is confirmed malicious.

## Step: Identify recipients & check exposure

**Action:** Search for the same email (by sender, subject, message ID, or by URL / attachment hash) over the last 7 days to assess blast radius and see whether any VIPs or finance staff are affected. Filter by delivery status (delivered, junked, quarantined, blocked, or removed by ZAP) and count only delivered items as exposed. Check click telemetry first; ask the user only as a secondary confirmation. If an attachment was downloaded or opened, check EDR to see whether it actually executed and isolate the endpoint if execution is confirmed.

**Data source:** Defender for Office 365 (Threat Explorer delivery status, `UrlClickEvents` in Advanced Hunting), Message Trace logs (current v2 version, up to 10 days of history), proxy logs, EDR console (for attachment execution).

**Output / Decision:**

- Attachment executed → isolate the endpoint, escalate to Tier 2, check the user's account (*Contain the account*), then continue to *Contain the email*.
- Anyone clicked a link → go to *Contain the account* first.
- No clicks and no attachment execution → go straight to *Contain the email*.

## Shared steps used by this branch

- [Contain the account](playbook.md#step-contain-the-account-shared-step) (only if a link was clicked or an attachment executed)
- [Contain the email - Purge & Block](playbook.md#step-contain-the-email---purge--block-shared-step)
- [Document & close](playbook.md#step-document--close)
