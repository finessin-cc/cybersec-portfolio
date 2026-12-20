# Analyst Checklist: Phishing & BEC

Quick reference for on-shift use. Full logic: [playbook.md](../playbook.md)

## Entry points
- [ ] User report or gateway alert → start at section 1
- [ ] Forwarding-rule alert → start at section 4 (contain the account), then classify (section 3)
- [ ] Finance report of a suspicious payment → start at section 3

## 1. Validate
- [ ] Save original `.eml` with full headers to the ticket
- [ ] Check SPF/DKIM/DMARC and From vs Reply-To
- [ ] Check link/attachment reputation (sandbox)
- [ ] Decide: malicious / no payload but impersonation / benign / inconclusive

## 2. Phishing branch
- [ ] Search all variants (sender, subject, message ID, URL, or attachment hash) over 7 days
- [ ] Filter by delivery status and count only delivered items as exposed
- [ ] Check whether VIPs or finance staff are among recipients
- [ ] Check click telemetry first before asking the user
- [ ] Check attachment execution; isolate the endpoint if confirmed
- [ ] If clicked or executed: contain the account before purging emails

## 3. BEC branch
- [ ] Ask Finance immediately: was any payment already sent? (do not wait for classification)
- [ ] If payment was sent: confirm Finance started a bank recall, escalate to Tier 2 / IR, involve Legal/DPO
- [ ] Classify: compromised internal mailbox / spoofed or lookalike sender / compromised vendor
- [ ] Internal mailbox compromised: escalate to Tier 2 / IR (skip account containment if already done)
- [ ] Vendor compromised: notify vendor via known-good contact, hold payments to changed details
- [ ] Verify out-of-band: Finance calls a verified number (HR directory / Vendor Master File), SOC supports; never reply to the email or use Slack/Teams
- [ ] If no payment was sent: Finance rejects the request and blocks the changed details

## 4. Shared steps: containment and closure
- [ ] Check for compromise signs (unusual sign-ins, new MFA methods, forwarding/transport rules, OAuth consents)
- [ ] If found, or as a deliberate precaution: reset password and revoke sessions
- [ ] Scope the mailbox (Sent Items, inbox rules, `MailItemsAccessed`) to spot lateral phishing
- [ ] Soft-delete exposed emails, verify no legitimate mail is included, then hard-delete
- [ ] Block sender domain, URL, and file hash (skip sender IPs)
- [ ] Close only after all parallel actions are done: record timeline, IOCs, affected users, actions; notify the reporter
