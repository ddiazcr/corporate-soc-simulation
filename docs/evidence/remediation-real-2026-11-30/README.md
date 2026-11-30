# Remediation proposals — model selection in REAL mode (2026-11-30)

The four real alerts of `ai_triage/eval_live_cases.json`, inserted as approved
cases in a fresh database per model and passed through `remediation.py` with
`AI_MODE=REAL`, once with `claude-haiku-4-5-20251001` (the live model) and
once with `claude-haiku-5-5` (the candidate). Run on the analysis host
(Windows 11, PowerShell) on `main` at [`6273d9c`](commit.txt). Nothing was
executed; no AD was touched.

## Result

| Case (alert) | Baseline | Haiku 4.5 | Haiku 5.5 | Script |
|---|---|---|---|---|
| 100212, honeytoken ticket requested by `crojas@LAB.LOCAL` (4769) | R1 | R1 | R1 | R1 for `crojas@LAB.LOCAL`, `-ConfirmSid` required |
| 100230, decoy read (4662) | none | abstained | abstained | — |
| 100230, decoy read (4662) | none | abstained | abstained | — |
| 100220, `Carlos Rojas` added to Domain Admins (4728) | R3 | R3 | R3 | R3 for member SID `…-1107` in group SID `…-512` |

- **Both models chose exactly what the deterministic baseline chooses, 4/4.**
  On these cases the model's selection adds nothing over the fixed
  rule → playbook map; its contribution is the written justification. A set
  where the right answer differs from the map (e.g. a 4769 from a service
  account, or a group add the case itself marks as approved) would be needed
  to measure any added value.
- No proposal was rejected by validation; every identity came from the event,
  by role, as in the [offline replay](../remediation-offline-2026-11-30/). The
  script bodies match the offline ones; only the header (model, time) differs.
- Every script's SHA-256 matches the one recorded in `remediaciones`
  (checked on copies of the host's files: end of [`run-output.txt`](run-output.txt)).

## Justifications against the rubric

| Model | Findings |
|---|---|
| Haiku 4.5 | 1. Case 100212: "from an external IP". The source, 192.168.56.103, is Kali on the lab's host-only network; nothing in the alert says it is external. Its 100220 justification calls R3 "the appropriate remediation for unauthorized or suspicious group membership additions" without claiming this one was unauthorized. |
| Haiku 5.5 | None found. It marks Kerberoasting and unauthorized escalation as hypotheses ("hypothesis: the account's credentials may be exposed"; "a hypothesis of unauthorized escalation that the analyst should verify"), and states that the triage verdict is null, which is true in this replay. |

Scored by Claude, the same model family as the models; reviewed independently
before merge.

## Limits

- **No triage verdict in the replay.** The cases were inserted without
  `analisis_ia`, so the models received `triage_verdict: null`. In the live
  flow the verdict of the triage call is passed along.
- n = 4 alerts, one run per model. Haiku 5.5 runs without `temperature`.
- **Cost and latency were not recorded.** `remediation.py` computes the cost of
  the call but does not store it in `remediaciones` or print it; a gap to close
  before measuring this step.
- The authorised nature of the activities (planned triggers, the analyst's own
  reads) is outside what the alerts show; R1 and R3 are what the catalogue
  offers for those events, not a judgement that the activity was malicious.

## Files

- `scripts-<model>/` — the four generated scripts (CRLF, as written on the host).
- `run-output.txt` — the run's terminal output (proposals, `remediaciones`
  rows with the raw model proposals and hashes) and the hash check.
- `commit.txt` — the commit the run was made on.
