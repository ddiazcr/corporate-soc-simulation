"""Recompute tokens and cost of the 2026-11-30 stability run (Haiku 4.5, --repeat 5,
both sets) from the raw `usage` blocks, independently of the harness code.

List prices (USD per million tokens) for claude-haiku-4-5-20251001, as used in the
2026-11-24 benchmark (https://platform.claude.com/docs/en/about-claude/pricing):
input 1.00, output 5.00; cache read = 0.1x input; 5-minute cache write = 1.25x input.

Usage: python recompute_usage.py   (run from this folder)
"""
import json
import os

P_IN, P_OUT, M_READ, M_WRITE = 1.00, 5.00, 0.10, 1.25
aqui = os.path.dirname(os.path.abspath(__file__))

for s in ("mixed", "live"):
    total, n = 0.0, 0
    tot = {"in": 0, "out": 0, "think": 0, "read": 0, "write": 0}
    with open(os.path.join(aqui, s, "eval_raw_responses.claude-haiku-4-5-20251001.jsonl"), encoding="utf-8") as f:
        for linea in f:
            u = json.loads(linea)["usage"]
            ti, to = u["input_tokens"], u["output_tokens"]
            cr = u.get("cache_read_input_tokens", 0) or 0
            cw = u.get("cache_creation_input_tokens", 0) or 0
            th = (u.get("output_tokens_details") or {}).get("thinking_tokens", 0) or 0
            total += (ti * P_IN + to * P_OUT + cr * P_IN * M_READ + cw * P_IN * M_WRITE) / 1e6
            n += 1
            for k, v in (("in", ti), ("out", to), ("think", th), ("read", cr), ("write", cw)):
                tot[k] += v
    with open(os.path.join(aqui, s, "eval_results.claude-haiku-4-5-20251001.json"), encoding="utf-8") as f:
        reportado = json.load(f)["resumen"]["costo_total_usd"]
    print(f"== {s}: {n} calls | in={tot['in']} cache_read={tot['read']} cache_write={tot['write']} "
          f"out={tot['out']} thinking={tot['think']}")
    print(f"   recomputed ${total:.6f} | reported ${reportado:.6f} | "
          f"{'MATCH' if abs(total - reportado) < 1e-5 else 'MISMATCH'}")
