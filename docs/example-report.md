# Phishing triage: phishing_credential_harvest.eml

## Message

- Subject: Action required: your mailbox storage is full
- Date: 2026-03-02T09:14:52+00:00
- Message-ID: <7c1f9a20-4b83-4e5d-9a02-1f6e83b4d907@secure-verify.top>
- From: no-reply@microsoft-account-services.top
- Display name: Microsoft 365 Support
- Reply-To: billing-recovery@mail-refund-desk.top
- Return-Path: bounce@sendgrid-relay-99.top
- To: j.kowalski@contoso.com

## Findings

| Severity | Check | Evidence |
| --- | --- | --- |
| high | reply-to mismatch | From is no-reply@microsoft-account-services.top but replies go to billing-recovery@mail-refund-desk.top |
| high | envelope sender mismatch | Return-Path domain sendgrid-relay-99.top does not match the From domain microsoft-account-services.top; SPF was evaluated against the envelope sender |
| high | dmarc fail | DMARC=fail |
| high | brand impersonation | display name claims 'microsoft' but the message is from microsoft-account-services.top |
| high | link text disagrees with target | link reads microsoftonline.com but points at secure-verify.top |
| notable | spf softfail | SPF=softfail |
| notable | dkim fail | DKIM=fail |
| notable | attachment | Mailbox_Report.pdf.zip: archive, contents not inspected |

## Context

- first external hop 198.51.100.7 via localhost
- 2 URL(s) extracted; all defanged in the report

## Authentication

| Mechanism | Result |
| --- | --- |
| COMPAUTH | fail |
| DKIM | fail |
| DMARC | fail |
| SPF | softfail |

## Delivery path

| # | From | By | Source IP | Scope | Time |
| --- | --- | --- | --- | --- | --- |
| 0 | localhost | relay-out.sendgrid-relay-99.top | 198[.]51[.]100[.]7 | documentation | 2026-03-02T09:14:55+00:00 |
| 1 | relay-out.sendgrid-relay-99.top | mx01.contoso.com | 203[.]0[.]113[.]45 | documentation | 2026-03-02T09:15:01+00:00 |
| 2 | mx01.contoso.com | exch02.contoso.com | 10[.]20[.]5[.]11 | private | 2026-03-02T09:15:04+00:00 |

## Attachments

| Filename | Type | Bytes | SHA-256 | Note |
| --- | --- | --- | --- | --- |
| Mailbox_Report.pdf.zip | application/zip | 57 | `9f7a5bd8afff7729a31a133a354437f43c02241840bcbab4ee12e2d653651b6e` | archive, contents not inspected |

## Indicators

Defanged so they cannot be resolved or clicked from this report.

**domain**

- `exch02[.]contoso[.]com`
- `login-microsoft[.]secure-verify[.]top`
- `login[.]microsoftonline[.]com`
- `mx[.]contoso[.]com`
- `mx01[.]contoso[.]com`
- `relay-out[.]sendgrid-relay-99[.]top`

**email**

- `7c1f9a20-4b83-4e5d-9a02-1f6e83b4d907[@]secure-verify[.]top`
- `billing-recovery[@]mail-refund-desk[.]top`
- `bounce[@]sendgrid-relay-99[.]top`
- `j[.]kowalski[@]contoso[.]com`
- `no-reply[@]microsoft-account-services[.]top`

**ipv4**

- `10[.]20[.]5[.]11`  (private)
- `10[.]20[.]5[.]30`  (private)
- `198[.]51[.]100[.]7`  (documentation)
- `203[.]0[.]113[.]45`  (documentation)

**url**

- `hxxps://login-microsoft[.]secure-verify[.]top/auth?id=8891`
- `hxxps://login[.]microsoftonline[.]com/verify`


## Suggested next steps

1. Detonate the URLs in a sandbox rather than opening them from a workstation, and check whether any recipient visited them in proxy or DNS logs.
2. Submit the attachment hashes to your threat intelligence platform before detonating; a known sample saves the analysis.
3. Search the mail gateway for other recipients of the same Message-ID, subject or sender, and pull the message from those mailboxes.
4. Check whether the sending address appears elsewhere in mail flow logs over the last 30 days.
5. If any recipient entered credentials, reset them and revoke active sessions; a password reset alone leaves existing refresh tokens valid.
6. Record the confirmed indicators in the case and, if malicious, add them to the blocklist with an expiry so the list stays maintainable.
