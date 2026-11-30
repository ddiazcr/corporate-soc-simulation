# Remediation proposals — offline replay on the live cases (2026-11-30)

The four real alerts of `ai_triage/eval_live_cases.json` (100212, 100230 ×2,
100220), inserted as approved cases in a temporary database and passed through
`remediation.py` in **SIMULADO** mode: the deterministic baseline stands in
for the model, so this shows the identity extraction, protections, templates
and records, **not** the model's selection. No API call, nothing executed.

| Case (alert) | Baseline | Result | Identity used |
|---|---|---|---|
| 100212, honeytoken ticket requested by `crojas@LAB.LOCAL` (4769) | R1 | `proposed` → [`…-00000001-a1-R1.ps1`](a1b2c3d4e5f60001-00000001-a1-R1.ps1) | UPN `crojas@LAB.LOCAL`, matched in the event text; the script requires `-ConfirmSid` before any change |
| 100230, decoy read (4662) | none | `abstained` | — (a read of a decoy has no playbook; the subject is the built-in Administrator) |
| 100230, decoy read (4662) | none | `abstained` | — |
| 100220, `Carlos Rojas` added to Domain Admins by Administrator (4728) | R3 | `proposed` → [`…-00000004-a1-R3.ps1`](a1b2c3d4e5f60001-00000004-a1-R3.ps1) | member SID `…-1107` and group SID `…-512` from the event; the subject (`…-500`) is not used; the display name is not mapped to an account |

Full output and the `remediaciones` rows (versions, baseline, parameters,
state, SHA-256): [`run-output.txt`](run-output.txt). The case IDs are
synthetic (the replay uses a fresh database); the alerts are the real ones.

**Not shown here:** the model's own selection (REAL mode), and a preview of
the scripts on DC01. R3's preview only reaches `Remove-ADGroupMember -WhatIf`
while the member is in the group; with `crojas` not a member it stops at
"nothing to do", by design.
