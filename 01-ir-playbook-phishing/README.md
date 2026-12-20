## MITRE ATT&CK mapping

*ATT&CK Enterprise, checked December 2026.*

| Tactic | Technique | Evidence in this repo | Detection or response |
| :--- | :--- | :--- | :--- |
| Resource Development | T1583.001 Acquire Infrastructure: Domains | `TICKET-001`: `vendor-portal.example.com` registered 3 days before the campaign (SPF/DKIM/DMARC passed, but new domain age) | Domain-age & lookalike checks in `Validate the report`; block domain in TABL |
| Initial Access | T1566.002 Phishing: Spearphishing Link | `TICKET-001`: credential-harvesting URL `https://secure-update-login.example.com/auth` delivered to 9 mailboxes, clicked by Account A at 09:04 UTC | Threat Explorer, `UrlClickEvents`, sandbox / URL reputation; `Contain the email` |
| Credential Access | T1539 Steal Web Session Cookie | `TICKET-001`: consistent with session-token theft after the phishing click (intercept method such as AiTM proxy is not directly visible in tenant logs) | Entra ID sign-in details review; full session revocation + password reset in `Contain the account` |
| Initial Access *(also Persistence, Privilege Escalation, Defense Evasion in ATT&CK)* | T1078.004 Valid Accounts: Cloud Accounts | `TICKET-001`: attacker used stolen credentials/session token to sign in to Account A from `203.0.113.42` at 09:07 UTC | Entra ID Sign-in & Unified Audit Logs; session revocation, Conditional Access, CAE |
| Defense Evasion / Lateral Movement | T1550.004 Use Alternate Authentication Material: Web Session Cookie | `TICKET-001`: same sign-in event as above (`203.0.113.42` at 09:07 UTC, MFA satisfied by a token claim); this row describes the method (token replay), the row above describes the outcome (valid cloud account used) | Entra ID sign-in logs (token-claim indicator); full session revocation, CAE, phishing-resistant MFA (FIDO2) |
| Collection | T1114.003 Email Collection: Email Forwarding Rule | `TICKET-001`: `New-InboxRule` created at 09:09 UTC forwarding `"invoice"`/`"wire"` emails to `archive@collector.example.com` | Audit ops `New-InboxRule`, `Set-InboxRule`, `UpdateInboxRules`, `Set-Mailbox`; export & delete rule; Sigma rule candidate (Day 2) |
| Defense Evasion | T1656 Impersonation | Covered in `playbook.md` (BEC branch) *(lookalike sender is shown in `TICKET-001` as phishing infrastructure, not as a payment request)* | Auth & lookalike checks in `Classify the BEC type`; out-of-band phone verification |
| Impact | T1657 Financial Theft | Covered in `playbook.md` (BEC branch — no payment occurred in sample tickets) | `Quick payment check (Finance)` & `Assess financial impact and respond` (bank recall / hold request) |
