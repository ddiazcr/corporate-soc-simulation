# Evidence index

Every claim in this repository points to one of these folders. Each one keeps
the raw material (console captures, JSON results, raw model responses,
screenshots, hashes) and a README that says what was run, on which commit, and
what the result does and does not show. Ordered by date.

## Detection (Phases 2–3)

| Folder | What it proves |
|---|---|
| [`live-run-2026-11-08`](live-run-2026-11-08/) | Kerberoasting on the honeytoken, followed end to end: alert in the feed 1.90 s after the attack, verdict in Telegram at 8.27 s (one run, measured on the recording) |
| [`engine-test-2026-11-15`](engine-test-2026-11-15/) | The Kerberoasting rules were being shadowed by a built-in rule; the fix, tested on the Wazuh rule engine |
| [`live-kerberoast-2026-11-15`](live-kerberoast-2026-11-15/) | Kerberoasting from the network (Kali) raises rule 100212 after the fix |
| [`offline-kerberoast-2026-11-15`](offline-kerberoast-2026-11-15/) | Offline investigation of that alert: raw EVTX hashed on the DC, Hayabusa timeline, alert ↔ event matched field by field |

## AI-assisted triage (Phase 4)

| Folder | What it proves |
|---|---|
| [`benchmark-2026-11-10`](benchmark-2026-11-10/) | Labeled benchmark (10 alerts, attacks and benign look-alikes): 10/10, 0 false positives, 2/2 injections |
| [`benchmark-2026-11-10-structured-output`](benchmark-2026-11-10-structured-output/) | Same benchmark after switching to schema-constrained output |
| [`live-gate-windows-2026-11-18`](live-gate-windows-2026-11-18/) | The human approval gate works on the Windows analyst host |
| [`live-resume-2026-11-18`](live-resume-2026-11-18/) | An alert written while the feed was stopped is read on restart, and an interrupted review resumes on the same case (one case, one decision) |
| [`phase4-live-2026-11-20`](phase4-live-2026-11-20/) | Real model verdicts on live decoy-read and privileged-group alerts |
| [`benchmark-2026-11-24-model-comparison`](benchmark-2026-11-24-model-comparison/) | Three models compared with a scoring rubric fixed before reading any output |
| [`benchmark-2026-11-24-prompt-v2`](benchmark-2026-11-24-prompt-v2/) | The same comparison after a prompt revision, on synthetic and real alerts |
| [`haiku55-live-trial-2026-11-24`](haiku55-live-trial-2026-11-24/) | Controlled live trial of Haiku 5.5 |
| [`stability-2026-11-30`](stability-2026-11-30/) | Haiku 5.5 repeated 5 times per alert: decisions changed on 6 of 10 alerts → rolled back, as the rule fixed in advance required |
| [`stability-haiku45-2026-11-30`](stability-haiku45-2026-11-30/) | Haiku 4.5 under the same test: identical decision in every run → stays the default |

## Response proposals (Phase 4, remediation)

| Folder | What it proves |
|---|---|
| [`remediation-offline-2026-11-30`](remediation-offline-2026-11-30/) | Remediation scripts generated from fixed templates for the live cases, offline |
| [`remediation-real-2026-11-30`](remediation-real-2026-11-30/) | The model chooses the playbook in real mode; both models match the deterministic baseline 4/4 |
| [`remediation-preview-dc01-2026-11-30`](remediation-preview-dc01-2026-11-30/) | The scripts run on DC01 in preview mode (`-WhatIf`), change nothing and pass their safety checks |

## Hardening and lab operations (Phase 5)

| File or folder | What it proves |
|---|---|
| [`phase5-audit-before-after.txt`](phase5-audit-before-after.txt) | Raw output of the 14-check AD audit before and after hardening (7/14 → 13/14) |
| [`clock-sync-2026-11-25`](clock-sync-2026-11-25/) | Terminal outputs of the lab clock correction; explained in [`docs/lab-time-sync.md`](../lab-time-sync.md) |
