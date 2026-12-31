# SOC Incident Reports (LLM-assisted)
Generated: 2026-12-28 18:33

## Domain Admins Group Changed
**Severity:** 12 | **MITRE:** T1484 | **Events:** 2

Summary: The Wazuh alert indicates a change in the Domain Admins group, but no source IP is provided.
Assessment: Low to moderate severity; the change in group membership may be a legitimate configuration change.
Recommendation: Verify the group membership changes with the IT team and ensure the change aligns with organizational policies.

> Analyst note: the LLM rated this low/moderate, but adding a member to Domain
> Admins is a level-12 event and would be escalated after verification.

---

## Kerberoasting suspected: RC4 service ticket requested
**Severity:** 12 | **MITRE:** T1558.003 | **Events:** 1

Summary: Kerberoasting attempt from local machine (::1) targeting the svc-sql service.
Assessment: High severity; Kerberoasting can lead to lateral movement and privilege escalation.
Recommendation: Investigate the request, rotate the svc-sql password, move it to a gMSA and disable RC4.

---

## Multiple Windows Logon Failures
**Severity:** 10 | **MITRE:** T1110 | **Events:** 1

Summary: Multiple Windows logon failures from a single source in a short window.
Assessment: High severity; the pattern matches password spraying to find a weak password.
Recommendation: Enable account lockout, review the source host, and enforce MFA on admin accounts.
