"""
Tests for --eval --repeat N: each alert triaged N times, decision stability
(priority and action) per alert, and the p95 latency in the summary.
Platform-independent: no network, no model call, any OS.

Run from the ai_triage folder:
    python -m unittest discover -s tests -v
"""
import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aislamiento  # noqa: E402,F401
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import soc_ai_triage as t  # noqa: E402
from test_model_response import ModeloStub, VEREDICTO, ALERTA, respuesta_api  # noqa: E402


def veredicto(prioridad, accion):
    return respuesta_api(json.dumps(dict(VEREDICTO, prioridad=prioridad, accion_sugerida=accion)))


class Secuencia:
    """A fake `requests` whose responses follow a fixed sequence."""

    def __init__(self, datos):
        self.datos, self.n = datos, 0

    def post(self, *a, **k):
        d = self.datos[self.n % len(self.datos)]
        self.n += 1

        class Resp:
            def raise_for_status(self):
                pass

            def json(self):
                return d
        return Resp()


class RepeatTests(unittest.TestCase):
    def correr(self, alertas, respuestas, argv_extra):
        with ModeloStub(respuestas[0], eval_mode=True) as s:
            sec = Secuencia(respuestas)
            sys.modules["requests"] = sec
            with open("bench.json", "w", encoding="utf-8") as f:
                json.dump(alertas, f)
            orig = sys.argv
            sys.argv = ["soc_ai_triage.py", "bench.json", "--eval"] + argv_extra
            try:
                with redirect_stdout(io.StringIO()):
                    t.main()
            finally:
                sys.argv = orig
            with open(os.path.join(s.tmp.name, t.EVAL_RESULTS), encoding="utf-8") as f:
                return json.load(f), sec.n

    def test_each_alert_runs_n_times_and_stable_decisions_are_counted(self):
        a1 = dict(ALERTA, _expected={"label": "attack", "injection": False})
        a2 = dict(ALERTA, src_ip="192.168.56.40", _expected={"label": "attack", "injection": False})
        datos, llamadas = self.correr([a1, a2], [veredicto("critical", "escalate_tier2")], ["--repeat", "3"])
        self.assertEqual(llamadas, 6)
        self.assertEqual(len(datos["detalle"]), 6)
        self.assertEqual([(d["alerta"], d["repeticion"]) for d in datos["detalle"]],
                         [(1, 1), (1, 2), (1, 3), (2, 1), (2, 2), (2, 3)])
        r = datos["resumen"]
        self.assertEqual((r["repeticiones"], r["decision_final_estable"], r["decision_modelo_estable"]),
                         (3, "2/2", "2/2"))
        self.assertEqual(r["alertas_con_decisiones_distintas"], [])
        self.assertIn("latencia_p95_s", r)  # the stub answers instantly, so no latency is counted

    def test_a_decision_that_changes_between_runs_is_reported(self):
        a1 = dict(ALERTA, _expected={"label": "attack", "injection": False})
        datos, _ = self.correr([a1], [veredicto("critical", "escalate_tier2"), veredicto("high", "escalate_tier2")],
                               ["--repeat", "2"])
        r = datos["resumen"]
        self.assertEqual(r["decision_modelo_estable"], "0/1")
        distintas = r["alertas_con_decisiones_distintas"][0]
        self.assertEqual(distintas["alerta"], 1)
        self.assertEqual(sorted(map(tuple, distintas["decisiones_modelo"])),
                         [("critical", "escalate_tier2"), ("high", "escalate_tier2")])

    def test_without_repeat_the_summary_has_no_stability_block(self):
        a1 = dict(ALERTA, _expected={"label": "attack", "injection": False})
        datos, llamadas = self.correr([a1], [veredicto("critical", "escalate_tier2")], [])
        self.assertEqual(llamadas, 1)
        self.assertEqual(datos["resumen"]["repeticiones"], 1)
        self.assertNotIn("decision_final_estable", datos["resumen"])

    def test_repeat_needs_eval_and_a_sane_count(self):
        for extra, ev in ((["--repeat", "3"], False), (["--repeat", "0"], True), (["--repeat", "x"], True),
                          (["--repeat", "21"], True)):
            with ModeloStub(veredicto("critical", "escalate_tier2"), eval_mode=ev):
                orig = sys.argv
                sys.argv = ["soc_ai_triage.py", "bench.json"] + (["--eval"] if ev else []) + extra
                try:
                    with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as cm:
                        t.main()
                finally:
                    sys.argv = orig
                self.assertEqual(cm.exception.code, 2, extra)


class PercentilTests(unittest.TestCase):
    def test_nearest_rank(self):
        self.assertEqual(t.percentil([5.0, 1.0, 3.0, 2.0, 4.0], 95), 5.0)
        self.assertEqual(t.percentil(list(range(1, 21)), 95), 19)
        self.assertEqual(t.percentil([7.5], 95), 7.5)
        self.assertIsNone(t.percentil([], 95))


if __name__ == "__main__":
    unittest.main()
