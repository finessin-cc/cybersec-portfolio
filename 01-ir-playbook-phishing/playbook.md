# IR Playbook: Phishing & BEC Investigation

**Status:** Draft v1 · **Audience:** SOC Tier 1/2 analysts · **Environment:** Microsoft 365

## Scope

This playbook covers two related email-borne threats:

1. **Mass phishing** - credential-harvesting links or malicious attachments delivered to multiple recipients.
2. **Business Email Compromise (BEC)** - impersonation of executives or vendors, or abuse of a compromised mailbox, typically aiming at fraudulent payments or data theft.

## Detection Sources

- User report via the "Report phish" button
- Email security gateway alert
- Suspicious mailbox forwarding/inbox rule detected in audit logs
- Finance or management report of an unusual payment or bank-detail change request

## Assumed Environment

Microsoft 365 (Exchange Online, Defender for Office 365, Entra ID) with logs forwarded to a SIEM. Tool names are examples; the investigation logic applies to other email platforms.

## Entry Points

| Signal | Starting point |
|--------|----------------|
| User report or gateway alert | Validate the report |
| Forwarding rule alert | Contain the account (assume the mailbox may already be compromised) |
| Finance report of a suspicious payment/request | Quick payment check and Classify the BEC type, in parallel |

## Process Overview

```mermaid
flowchart TD
    %% Entry points
    E1([User report or gateway alert]) --> V["Validate the report"]
    E2([Forwarding-rule alert]) --> CA["Contain the account<br/><i>shared step</i>"]
    E3([Finance report of suspicious payment]) --> QPC["Quick payment check<br/>Finance"]
    E3 --> CBEC["Classify the BEC type"]

    %% Validation
    V -->|Benign or spam| CLOSE_BENIGN(["Close as benign<br/>notify reporter if any"])
    V -->|Inconclusive| ESC_T2(["Escalate to Tier 2"])
    V -->|Malicious link or attachment| IR_REC["Identify recipients<br/>filter by delivery status"]
    V -->|No payload, impersonation or payment request| QPC
    V -->|No payload, impersonation or payment request| CBEC

    %% Phishing branch
    IR_REC --> IR_ATT{"Attachment executed?<br/>EDR"}
    IR_ATT -->|Yes| ISO["Isolate endpoint<br/>escalate to Tier 2"] --> CA
    IR_ATT -->|No| IR_CLICK{"Anyone clicked?<br/>UrlClickEvents"}
    IR_CLICK -->|Yes| CA
    IR_CLICK -->|No| CE["Contain the email<br/><i>shared step</i>"]

    %% Shared step: Contain the account
    CA --> SIGNS{"Signs of<br/>compromise?"}
    SIGNS -->|Yes| ESC_ACC["Escalate to Tier 2 or IR<br/>do not pause containment"] --> RET
    SIGNS -->|No, forwarding alert only| CLOSE_BENIGN
    SIGNS -->|No, other entry| MON["Monitor<br/>optional precautionary reset"] --> RET
    RET{"Calling branch?"}
    RET -->|Phishing| CE
    RET -->|Forwarding-rule alert| SCOPE_FWD["Scope compromise<br/>Sent Items, rules, MailItemsAccessed<br/>list sent messages"] --> CBEC
    RET -->|BEC| SCOPE_BEC["Scope compromise<br/>Sent Items, rules, MailItemsAccessed"]
    SCOPE_BEC --> VER["Verify request<br/>out-of-band"]
    SCOPE_BEC --> CE

    %% BEC branch
    QPC -->|Payment already sent| ASSESS["Assess financial impact and respond<br/><i>update existing case if running</i>"]
    QPC -->|No payment yet, hold request| CBEC

    CBEC -->|Compromised internal mailbox| ESC_BEC["Escalate to Tier 2 or IR"]
    ESC_BEC --> ALREADY{"Account already<br/>contained?"}
    ALREADY -->|No| CA
    ALREADY -->|Yes| VER
    ALREADY -->|Yes| CE

    CBEC -->|Spoofed or lookalike sender| BLK["Block sender, domain<br/>and lookalike indicators"]
    BLK --> CE
    BLK --> VER

    CBEC -->|Compromised external vendor| VEND["Notify vendor via known-good contact<br/>hold payment to changed details"]
    VEND --> CE
    VEND --> VER

    VER -->|Confirmed legitimate, vendor case or misclassified spoof| LIFT["Lift hold if placed"] --> DC
    VER -->|Unconfirmed or fraudulent| ASSESS

    ASSESS --> PAID{"Payment sent<br/>or data exposed?"}
    PAID -->|Yes| URG["Urgent escalation<br/>Finance, Legal, DPO, IR"] --> CE
    PAID -->|No| REJ["Finance rejects request<br/>blocks changed details"] --> CE

    %% Closing
    CE --> DC(["Document and close"])
    
```

Detailed steps by branch:

- [Phishing branch](playbook-phishing.md)
- [BEC branch](playbook-bec.md)
- Shared steps (below)

---

## Step: Validate the report

**Action:** Save the original email (`.eml` with full headers) as evidence. Check SPF/DKIM/DMARC results, look for a mismatch between `From` and `Reply-To`, and check the reputation of any links or attachments in a sandbox.

**Data source:** Email security gateway alerts (e.g., Defender for Office 365 / Threat Explorer), message headers, sandbox / URL reputation tool.

**Output / Decision:**

- Confirmed malicious (link/attachment) → go to *Identify recipients & check exposure* ([Phishing branch](playbook-phishing.md)).
- No payload, but impersonation or payment/data request → run *Quick payment check (Finance)* in parallel with *Classify the BEC type* ([BEC branch](playbook-bec.md)).
- Benign or spam → close (no further action), send feedback to the reporter.
- Inconclusive → escalate to Tier 2 for deeper analysis.

---

# Shared Steps

## Step: Contain the account (shared step)

Run once per affected account. If the account was already contained earlier in the case, skip to the return rule.

**Action:** Remember that a click does not automatically mean credentials were stolen, while an executed attachment may indicate an infostealer. Check for signs of compromise after the click/execution time (or alert time): unusual sign-ins, newly added MFA methods, inbox forwarding rules, transport rules, and malicious OAuth app consents. If suspicious activity is found, or if we choose to reset as a precaution, reset the password and revoke active sessions. Existing access tokens may stay valid for up to ~1 hour if Continuous Access Evaluation (CAE) is not enabled.

**Data source:** Identity provider sign-in and audit logs (e.g., Entra ID / Okta), mailbox forwarding settings and inbox/transport rules, Enterprise Apps / OAuth consents.

**Output / Decision:**

- Signs of compromise found → escalate to Tier 2 / Incident Response and continue (do not pause containment).
- No signs of compromise (precautionary reset optional) → monitor the account and continue.

**Return:** continue with the calling branch:

- From Phishing → *Contain the email*.
- From BEC → scope the compromise (Sent Items, inbox rules, `MailItemsAccessed` if licensed), then *Verify the request out-of-band*.
- From a forwarding-rule alert (no known message) → scope the compromise (Sent Items, rules, `MailItemsAccessed`), identify any messages sent from the account, then *Classify the BEC type*.

---

## Step: Contain the email - Purge & Block (shared step)

**Action:** Soft-delete the malicious email from all exposed inboxes (it moves to Recoverable Items, so it can be restored if there was a mistake). After verification (verdict confirmed and no legitimate correspondence among the target messages), perform a hard delete so users cannot restore it. Block the sender domain, URL, and file hash to stop new emails. Do not rely on blocking sender IPs, as they change too often.

**Data source:** Email remediation tool (soft delete → hard delete), Tenant Allow/Block Lists (TABL).

**Output / Decision:** All copies removed and IOCs blocked → *Document & close* (or hand off to Tier 2 if escalated).

---

## Step: Document & close

**Action:** Record the full incident timeline, confirmed IOCs, affected users, and containment actions in the ticket. Send feedback to the reporter, and issue a user reminder/advisory if needed.

**Data source:** Ticketing system / SIEM case notes, email reporting mailbox.

**Output / Decision:** Ticket updated and closed (or linked to an active Tier 2 / IR case).
