---
id: RB-IAM-001
title: Account Lockout, MFA Reset and Access Provisioning
category: IAM_ACCESS
owner: Identity & Access Management
review_cycle: quarterly
last_reviewed: 2026-10-14
keywords: account locked, lockout, too many failed logins, invalid password, mfa, otp, authenticator, access request, provisioning, sso, ldap, active directory, kerberos
---

# Account Lockout, MFA Reset and Access Provisioning

## 1. Scope

Applies to workforce identities in the corporate directory (Active Directory / Entra ID) and the SSO
identity provider. Covers:

- Accounts locked by the failed-login threshold (default: 10 failures in 15 minutes).
- MFA device loss, re-enrollment and OTP drift.
- Standard access provisioning for groups that do not grant administrative rights.

Out of scope: privileged accounts (`adm-*`, `*-admin`, `svc-*`, break-glass), which follow
RB-SEC-002 §5 and always require a human approver.

## 2. Triage signals

| Signal | Interpretation | Severity |
|---|---|---|
| `AUTH_FAILURE` bursts from a single known workstation, same user | Stale cached credential (mapped drive, mobile mail client, saved RDP) | P3 |
| Lockout immediately after a password rotation | Device still presenting the old password | P3 |
| Failures from many source IPs or from outside corporate egress ranges | Possible password spraying - **reclassify as ENDPOINT_SECURITY** | P2 |
| Lockout of an executive or privileged account | Possible targeted attack | P2 |
| Lockout affecting > 50 users within 10 minutes | Directory or IdP incident - **reclassify as INFRA_OUTAGE** | P1 |

## 3. Investigation procedure

1. Query the authentication logs for the affected user over the last 60 minutes
   (`query_system_logs` with `source=auth`).
2. Confirm that all failures originate from **one** known host or from the user's registered device.
3. Confirm there is **no** successful login from an unusual geography or ASN in the same window.
4. Check ticket history: more than 3 lockouts in 30 days means the root cause (stale credential)
   was never fixed - add a remediation note for the service desk.

## 4. Automated remediation (pre-approved)

When §3 shows a benign pattern, the IAM agent MAY, without human approval:

1. `unlock_user_account(username, reason)` - clears the lockout counter. The tool is idempotent.
2. `update_ticket` with a summary of evidence and the action taken.
3. `close_ticket` with resolution code `AUTO_RESOLVED_UNLOCK`.

Always add a user-facing note recommending they update saved credentials on the offending device.

## 5. Escalation criteria (human approval required)

- The account is privileged, executive/VIP or a service account.
- Any successful authentication from an unexpected location in the investigation window.
- The user reports they did **not** initiate the failed logins.
- A third lockout within 24 hours.

## 6. Prohibited actions

- Never reset a password or disable MFA without the user completing identity verification.
- Never add a user to a privileged group via automation.
- Never paste passwords, OTP seeds or recovery codes into tickets.
