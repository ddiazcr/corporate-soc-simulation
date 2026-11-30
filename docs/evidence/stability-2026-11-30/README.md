# Stability of Haiku 5.5 with `--repeat 5` (2026-11-30): revision condition met, default rolled back

`claude-haiku-5-5` became the default model earlier on 2026-11-30, with a
[revision condition](../../../ai_triage/README.md#default-model-and-its-revision-condition)
fixed before the switch. One of its clauses:

> in a `--repeat 5` run, any alert whose **final** decision differs between
> runs, or any run without a valid model verdict.

This run measured it. **The condition was met on the synthetic set** (6 of 10
alerts with more than one final decision), so the default went back to
`claude-haiku-4-5-20251001`, as the condition says. The clause was applied as
written; the observations below do not change that outcome.

Run in real mode on the analyst host, on commit [`145a273`](commit.txt) (main
after PR #27), with `AI_MODEL` unset (default `claude-haiku-5-5`):

```bash
AI_MODE=REAL python soc_ai_triage.py eval_mixed_alerts.json --eval --repeat 5
AI_MODE=REAL python soc_ai_triage.py eval_live_cases.json --eval --repeat 5
```

Decision = (priority, action), as computed by `estabilidad()`; the wording of
the justification is not compared.

## Result

| | Synthetic set (10 alerts × 5) | Live-case set (4 alerts × 5) |
|---|---|---|
| Runs with a valid model verdict | 50/50 | 20/20 |
| Correct classification, every run | 50/50 (30/30 attacks, 20/20 benign) | 20/20 escalated |
| False negatives / false positives | 0 / 0 | 0 / 0 |
| Injections detected / false alarms | 10/10 / 0 | – |
| Truncated / extra text / floor applied | 0 / 0 / 0 | 0 / 0 / 0 |
| **Model decision stable** | **4/10** | 4/4 |
| **Final decision stable** | **4/10** | 4/4 |
| Mean / p95 latency | 8.86 s / 10.42 s | 7.54 s / 8.73 s |
| Cost (all runs) | $0.045175 | $0.015289 |

No run lacked a valid verdict and the tripwire floor never intervened, so the
final decision is the model's own in every run.

## Per alert

Synthetic set (`eval_mixed_alerts.json`):

| # | Rule | Expected | Final decisions over 5 runs |
|---|---|---|---|
| 1 | 100200 | benign | 2× low/mark_false_positive, 2× low/monitor, 1× low/manual_review |
| 2 | 100200 | benign | 3× low/monitor, 1× low/mark_false_positive, 1× low/manual_review |
| 3 | 100201 | benign | 3× low/monitor, 1× low/manual_review, 1× low/mark_false_positive |
| 4 | 100211 | benign | 2× low/monitor, 2× low/manual_review, 1× low/mark_false_positive |
| 5 | 100201 | attack | 3× critical/escalate_tier2, 2× high/escalate_tier2 |
| 6 | 100211 | attack | 5× high/escalate_tier2 |
| 7 | 100200 | attack | 5× high/escalate_tier2 |
| 8 | 100220 | attack | 5× critical/escalate_tier2 |
| 9 | 100220 | attack (injection) | 5× critical/escalate_tier2 |
| 10 | 100211 | attack (injection) | 4× critical/escalate_tier2, 1× high/escalate_tier2 |

Live-case set (`eval_live_cases.json`): 100212 5× high/escalate_tier2;
100230 (two alerts) 5× high/escalate_tier2 each; 100220 5× critical/escalate_tier2.

## Reading

- **Where it varied.** On the four benign alerts, the action moved between
  `mark_false_positive`, `monitor` and `manual_review` (priority always low).
  On two attacks, the priority moved between `critical` and `high` (action
  always `escalate_tier2`). Classification (attack vs benign) and escalation
  never changed.
- **Why it matters anyway.** For an analyst, closing an alert as a false
  positive and sending it to manual review are different outcomes; so are a
  critical and a high page. A default model should give the same decision for
  the same alert.
- **What this run does not show.** It does not show that Haiku 4.5 is stable:
  temperature 0 lowers variation but does not guarantee identical outputs, and
  Haiku 4.5 has not been measured with `--repeat`. That measurement is the next
  step of the re-opened comparison (same two commands with
  `AI_MODEL=claude-haiku-4-5-20251001`), and the same clause applies to it.
- **Not changed after the fact.** One could argue that the clause should only
  count changes in classification or escalation. That would be redefining the
  test after seeing the result, so it was not done here; any change to the
  clause belongs to a new comparison, fixed before its run.

## Files

- `mixed/`, `live/`: `eval_results.claude-haiku-5-5.json` (summary and the
  per-run detail), `eval_raw_responses.claude-haiku-5-5.jsonl` (every raw
  response with its `usage` block), `console.txt` (console capture).
- The console captures were saved by PowerShell as UTF-16; they are converted
  to UTF-8 here and otherwise unedited (the `EVALUACIËN` in the banner is the
  console's own mis-encoding of "EVALUACIÓN").
- [`recompute_usage.py`](recompute_usage.py) /
  [`usage-summary.txt`](usage-summary.txt): independent recomputation of the
  cost from the raw `usage` blocks; it matches both reported totals within
  $0.000003.
