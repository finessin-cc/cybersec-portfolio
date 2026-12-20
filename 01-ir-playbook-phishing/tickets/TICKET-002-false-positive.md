# TICKET-002: Legitimate Vendor Newsletter Flagged for From / Reply-To Mismatch

**Verdict:** False Positive (Benign) · **Severity:** Informational · **Status:** Closed  
**Source:** User report (phishing button) & Gateway warning banner · **Reporter:** Operations Coordinator (role, not name)

## Timeline (UTC)

| Time | Event |
| :--- | :--- |
| 11:02 | Email from `updates@vendor.example.com` (Reply-To: `campaign@mail-service.example.com`) delivered with an external/mismatch warning banner. |
| 11:08 | Operations Coordinator reported the email via the report-phishing button. |
| 11:11 | Analyst saved `.eml` with full headers and started validation (`Validate the report`). |
| 11:18 | Verified authentication alignment (DKIM/DMARC), domain age, links, content (no BEC indicators), and confirmed campaign legitimacy with the internal Vendor Owner. |
| 11:22 | Closed ticket as False Positive (Benign) and sent feedback to the reporter. |

## Analysis

- **Authentication & DMARC alignment:** Message headers showed `SPF: pass` (Return-Path on `mail-service.example.com`, authorized in the vendor's SPF record, though not domain-aligned with `From`). **`DMARC: pass` was achieved through DKIM alignment:** the message was DKIM-signed with `d=vendor.example.com`, which aligns with the `From` domain (`vendor.example.com`).
- **Domain age & reputation:** Both `vendor.example.com` and `mail-service.example.com` are well-established domains with clean reputation (no recent registration or lookalike characteristics).
- **Link & BEC check:** All URLs in the email body resolve to the vendor's legitimate domain (`https://vendor.example.com/news/...`) and returned clean verdicts in URL reputation checks. Content contains no payment, bank-detail, credential, or attachment request, so the vendor-compromise BEC path was not applicable.
- **Business confirmation:** The internal Vendor Owner confirmed that the company is subscribed to this vendor's quarterly product updates sent via that marketing service.

## Actions taken

1. No account containment or email purge required.
2. Sent feedback to the Operations Coordinator confirming the email is legitimate and thanking them for reporting a suspicious mismatch.
3. Logged the ticket as False Positive (Benign) and closed.

## IOCs

None.

## Playbook path

1. `Validate the report` → Benign → Close (no further action), send feedback to reporter.

## Lessons learned

- **Reduce alert fatigue safely (narrow tuning, not blanket allowlist):** Do not allowlist the entire `mail-service.example.com` platform (thousands of tenants use it, including potential attackers). Instead, suppress only the warning banner or tune the rule for the specific pair: `From = updates@vendor.example.com` **with a valid DKIM signature from `d=vendor.example.com`**, keeping full gateway scanning active for the service.
- **User feedback:** Reinforce positive reporting behavior: checking `From` vs. `Reply-To` mismatches is the right habit, and reporting uncertainty to SOC is always preferred over clicking blindly.
