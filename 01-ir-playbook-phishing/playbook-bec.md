# Branch: BEC (Business Email Compromise)

Part of the [IR Playbook: Phishing & BEC Investigation](playbook.md).
Entered from *Validate the report* (no payload, but impersonation or a payment/data request), from a Finance report, or from a forwarding-rule alert after *Contain the account*.

## Step: Quick payment check (Finance)

**Action:** Ask Finance whether any payment, invoice update, or bank-detail change has already been processed for this request. Do not wait for classification to finish.

**Data source:** ERP/Finance payment status, Finance escalation contact.

**Output / Decision:**

- Payment already sent → go to *Assess financial impact and respond* immediately (urgent), in parallel with *Classify the BEC type*.
- No payment yet → ask Finance to hold the request, continue with *Classify the BEC type*.

---

## Step: Classify the BEC type

**Action:** Determine whether the email is a spoofed/lookalike sender, a compromised internal mailbox, or a compromised external vendor mailbox. Check authentication headers (SPF/DKIM/DMARC), display-name vs. address mismatches, domain age and visual similarity (e.g., `rn` instead of `m`; rely on this over WHOIS, which is often privacy-redacted), and review sign-in logs for internal senders.

**Data source:** Email headers, domain reputation/age tools, Entra ID / IdP sign-in and audit logs, Exchange mailbox/transport audit logs.

**Output / Decision:**

- **Compromised internal mailbox** → escalate to Tier 2 / IR. Run *Contain the account* (skip if the account was already contained), scope the compromise (Sent Items, inbox rules, `MailItemsAccessed` audit logs if licensed, to spot lateral phishing), then continue to *Verify the request out-of-band* and *Contain the email*.
- **Spoofed or lookalike external sender** → block sender/domain/lookalike indicators, run *Contain the email* to purge copies from all inboxes, and continue to *Verify the request out-of-band*.
- **Compromised external vendor mailbox** (SPF/DKIM/DMARC pass, real vendor domain, but unusual urgency or bank-detail change; no access to vendor sign-in logs) → notify the vendor via a known-good contact, place an immediate hold on payments to the changed details, run *Contain the email* for any other internal recipients, and continue to *Verify the request out-of-band*.

---

## Step: Verify the request out-of-band

**Action:** Do not reply to the email thread, do not use contact details from the message, and do not use Slack/Teams (if the executive's account is compromised, the attacker may be there too). Have the payment owner (Finance) call the supposed sender using a previously verified phone number from the HR directory or Vendor Master File, with SOC providing context and support.

**Data source:** Corporate HR directory, CRM / Vendor Master File (verified phone numbers).

**Output / Decision:**

- Request confirmed legitimate (applies to the vendor case, or if the spoofing verdict turns out to be wrong; in that case reclassify) → lift the payment hold (if one was placed), document the verification, and go to *Document & close*.
- Request unconfirmed or fraudulent → treat as active BEC and go to *Assess financial impact and respond*.

---

## Step: Assess financial impact and respond

If this step is already running (started from *Quick payment check*), update the existing case instead of opening a new escalation.

**Action:** Confirm whether any wire transfer, invoice/bank-detail update, payroll change, or sensitive data disclosure has occurred.

- **If payment was already sent:** immediately confirm that Finance/Treasury initiated a bank recall/hold, escalate to Tier 2 / IR with full audit trails, and involve Legal/DPO. Legal/DPO decides on regulatory notification (e.g., GDPR, NIS2 where applicable).
- **If no payment was sent:** explicitly instruct Finance to reject the request and block the changed bank details/invoice (prevented loss).
- **In both outcomes:** ensure *Contain the email* has searched for and purged related messages from all other recipients' inboxes.

**Data source:** ERP/Finance payment status, banking/treasury escalation channel, DLP/audit logs, email remediation tool, ticketing/IR bridge.

**Output / Decision:**

- Payment sent or data exposed → urgent escalation (Finance, Legal, DPO, IR), complete *Contain the email*, then *Document & close*.
- No payment sent and no data exposed → confirm Finance blocked the request, complete *Contain the email*, then *Document & close*.

---

## Shared steps used by this branch

- [Contain the account](playbook.md#step-contain-the-account-shared-step)
- [Contain the email - Purge & Block](playbook.md#step-contain-the-email---purge--block-shared-step)
- [Document & close](playbook.md#step-document--close)
