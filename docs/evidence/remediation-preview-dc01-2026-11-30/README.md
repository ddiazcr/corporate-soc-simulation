# Remediation scripts — preview (`-WhatIf`) on DC01 (2026-11-30)

The two scripts Haiku 5.5's selection produced in the
[REAL-mode run](../remediation-real-2026-11-30/) (R1 for `crojas@LAB.LOCAL`,
R3 for member `…-1107` in Domain Admins), run by the analyst on DC01 **without
`-Apply`**. Raw session: [`dc01-session.txt`](dc01-session.txt).

| Step | Expected | Observed |
|---|---|---|
| Scripts written on DC01 from base64 of the committed files | SHA-256 equal to the recorded ones | ✅ both `MATCH` (R1 `81b11ae9…`, R3 `a01ccee5…`) |
| Planned trigger: `crojas` added to Domain Admins | members `Administrator`, `crojas` | ✅ at 20:05:34Z (DC01 clock) |
| R3 preview | domain and identity checks pass; current-state check finds the member; the removal only previewed | ✅ `Group: Domain Admins (…-512)  Member: crojas (…-1107)`, then `What if: Performing the operation "Set" on target "CN=Domain Admins,CN=Users,DC=lab,DC=local".` (the ActiveDirectory module words a membership removal as a "Set" on the group) |
| Membership after the R3 preview | unchanged | ✅ `Administrator`, `crojas` |
| R1 preview with `-ConfirmSid` (SID taken by the analyst with `Get-ADUser crojas`) | account resolved by UPN, SID confirmed, not protected; two previews; no password prompt | ✅ `Account: crojas  SID: …-1107  Enabled: True  PasswordLastSet: 11/15/2026 13:30:31`; `What if: … "Set-ADAccountPassword" …`; `What if: … "Set" on target "CN=Carlos Rojas,…"` (the `ChangePasswordAtLogon` change); no prompt |
| `crojas` removed by hand | members `Administrator` | ✅ at 20:05:54Z |

**What this shows:** the generated scripts run on the domain controller as
written, their checks pass on the real objects (domain DNS name and SID, SIDs
of group and member, protected-account check, current membership), and
without `-Apply` they change nothing: the membership was the same before and
after the R3 preview, and R1 asked for no password.

**What it does not show:** that the remediation works when applied. No script
was run with `-Apply`; the account's password and the group membership were
not changed by any script (the removal at the end was the analyst's own
command, closing the planned trigger). The negative paths of the checks
(wrong domain, SID mismatch, protected account) were not exercised: the Python
tests check that they are present in the rendered script, and none has been
run in PowerShell.

The planned add is expected to raise rule 100220 in Wazuh; not verified in
this session (the triage feed was not running), and that alert is not part of
this evidence.
