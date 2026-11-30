"""
Tests for remediation.py: approval semantics, role-bound identities, protected
accounts, abstention, path safety, retries, records, and that nothing can be
executed. Platform-independent: no network, no model call, any OS.

Run from the ai_triage folder:
    python -m unittest discover -s tests -v
"""
import ast
import copy
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest


def leer(ruta, modo="r"):
    with open(ruta, modo, **({} if "b" in modo else {"encoding": "utf-8"})) as f:
        return f.read()

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aislamiento  # noqa: E402,F401
AI_TRIAGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, AI_TRIAGE)

import soc_ai_triage as t  # noqa: E402
import remediation as rem  # noqa: E402

with open(os.path.join(AI_TRIAGE, "eval_live_cases.json"), encoding="utf-8") as f:
    VIVOS = [{k: v for k, v in a.items() if not k.startswith("_")} for a in json.load(f)]
A_100212, A_100230, A_100220 = VIVOS[0], VIVOS[1], VIVOS[3]
DOM = rem.DOMINIO_SID


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cwd = os.getcwd()
        os.chdir(self.tmp.name)
        self.orig = (t.MODE, rem.DIR_SALIDA, rem.pedir_seleccion)
        t.MODE = "SIMULADO"
        rem.DIR_SALIDA = os.path.join(self.tmp.name, "out")
        self.conn = t.init_db()
        self.n = 0

    def tearDown(self):
        t.MODE, rem.DIR_SALIDA, rem.pedir_seleccion = self.orig
        self.conn.close()
        os.chdir(self.cwd)
        self.tmp.cleanup()

    def caso(self, alerta, decision="approved"):
        self.n += 1
        caso_id = f"{self.n:016x}-{self.n:08x}"
        self.conn.execute("INSERT INTO casos (id, regla, evidencia, analisis_ia, estado) VALUES (?,?,?,?,?)",
                          (caso_id, alerta["rule_id"], json.dumps(alerta), None, "analizado"))
        if decision:
            self.conn.execute("INSERT INTO decisiones (caso_id, decision) VALUES (?,?)", (caso_id, decision))
        self.conn.commit()
        return caso_id

    def modelo(self, propuesta, texto=None):
        rem.pedir_seleccion = lambda a, an: (texto or json.dumps(propuesta), propuesta, {})

    def filas(self, caso_id):
        return self.conn.execute("SELECT intento, playbook, estado, motivo, ruta, sha256, parametros, "
                                 "propuesta_original, linea_base, catalogo_version, plantilla_version "
                                 "FROM remediaciones WHERE caso_id=? ORDER BY id", (caso_id,)).fetchall()


class ApprovalTests(Base):
    def test_only_an_approved_case_gets_a_proposal(self):
        for decision in ("rejected", "skipped", "pending", None):
            caso_id = self.caso(A_100220, decision)
            with self.assertRaises(rem.Rechazo):
                rem.proponer(self.conn, caso_id)
            self.assertEqual(self.filas(caso_id), [])

    def test_latest_decision_counts(self):
        caso_id = self.caso(A_100220, "approved")
        self.conn.execute("INSERT INTO decisiones (caso_id, decision) VALUES (?, 'rejected')", (caso_id,))
        with self.assertRaises(rem.Rechazo):
            rem.proponer(self.conn, caso_id)

    def test_the_gate_says_what_approval_authorises(self):
        import io
        from contextlib import redirect_stdout
        out = io.StringIO()
        with redirect_stdout(out):
            t.solicitar_aprobacion(self.conn, "c1", {"accion_sugerida": "escalate_tier2"}, entrada=lambda _: "a")
        self.assertIn("solo generar una propuesta", out.getvalue())
        self.assertIn("no aprueba su contenido ni su ejecución", out.getvalue())


class IdentityTests(Base):
    def test_r3_uses_the_added_member_and_the_group_never_the_subject(self):
        caso_id = self.caso(A_100220)
        (estado, pb, ruta), = rem.proponer(self.conn, caso_id)
        self.assertEqual((estado, pb), ("proposed", "R3"))
        params = json.loads(self.filas(caso_id)[0][6])
        self.assertEqual(params["member_sid"], f"{DOM}-1107")   # Carlos Rojas, the member
        self.assertEqual(params["group_sid"], f"{DOM}-512")     # Domain Admins
        script = leer(ruta)
        self.assertNotIn(f"{DOM}-500'", script)                 # the subject (Administrator) is never targeted
        self.assertNotIn("Carlos Rojas", script)                # display name never used as an identity

    def test_display_name_is_not_mapped_to_an_account(self):
        alerta = dict(A_100212, target_user="Carlos Rojas",
                      raw_log=A_100212["raw_log"].replace("crojas@LAB.LOCAL", "Carlos Rojas"))
        caso_id = self.caso(alerta)
        (estado, pb, motivo), = rem.proponer(self.conn, caso_id)
        self.assertEqual((estado, pb), ("rejected", "R1"))
        self.assertIn("not a UPN", motivo)

    def test_upn_outside_the_lab_domain_is_refused(self):
        alerta = dict(A_100212, target_user="crojas@EVIL.COM",
                      raw_log=A_100212["raw_log"].replace("crojas@LAB.LOCAL", "crojas@EVIL.COM"))
        (estado, _, _), = rem.proponer(self.conn, self.caso(alerta))
        self.assertEqual(estado, "rejected")

    def test_target_user_must_match_raw_log(self):
        alerta = dict(A_100212, target_user="jlopez@LAB.LOCAL")
        (estado, _, motivo), = rem.proponer(self.conn, self.caso(alerta))
        self.assertEqual(estado, "rejected")
        self.assertIn("does not match", motivo)

    def test_injected_second_member_label_makes_r3_abstain(self):
        raw = A_100220["raw_log"].replace(
            "Account Name: CN=Carlos Rojas",
            f"Account Name: CN=x Member: Security ID: {DOM}-1105 Group: Security ID: {DOM}-519")
        (estado, _, motivo), = rem.proponer(self.conn, self.caso(dict(A_100220, raw_log=raw)))
        self.assertEqual(estado, "rejected")
        self.assertIn("need exactly 1", motivo)

    def test_injection_in_target_user_never_reaches_a_script(self):
        alerta = dict(A_100212, target_user="crojas@LAB.LOCAL'; Remove-ADUser x; '")
        (estado, _, _), = rem.proponer(self.conn, self.caso(alerta))
        self.assertEqual(estado, "rejected")
        self.assertFalse(os.path.exists(rem.DIR_SALIDA) and os.listdir(rem.DIR_SALIDA))

    def test_value_check_refuses_quotes_as_a_second_barrier(self):
        with self.assertRaises(rem.Rechazo):
            rem._ps("a'b")


class ProtectedTests(Base):
    def r3_member(self, rid, grupo=f"{DOM}-512"):
        raw = (A_100220["raw_log"].replace(f"{DOM}-1107", f"{DOM}-{rid}")
               .replace("Group: Security ID: " + f"{DOM}-512", "Group: Security ID: " + grupo))
        (estado, _, motivo), = rem.proponer(self.conn, self.caso(dict(A_100220, raw_log=raw)))
        return estado, motivo

    def test_builtin_administrator_and_krbtgt_are_protected(self):
        for rid in ("500", "502"):
            estado, motivo = self.r3_member(rid)
            self.assertEqual(estado, "rejected")
            self.assertIn("protected", motivo)

    def test_decoy_is_protected(self):
        estado, motivo = self.r3_member("1114")
        self.assertEqual(estado, "rejected")
        self.assertIn("decoy", motivo)

    def test_group_outside_the_allowlist_is_refused(self):
        estado, motivo = self.r3_member("1107", grupo=f"{DOM}-513")  # Domain Users
        self.assertEqual(estado, "rejected")
        self.assertIn("allowlist", motivo)

    def r3_member_name(self, nombre, rid="1120"):
        raw = (A_100220["raw_log"].replace(f"{DOM}-1107", f"{DOM}-{rid}")
               .replace("CN=Carlos Rojas,", f"CN={nombre},"))
        return rem.proponer(self.conn, self.caso(dict(A_100220, raw_log=raw)))

    def test_r3_refuses_service_account_and_decoy_members_by_name(self):
        for nombre, palabra in (("svc_backup", "service account"), ("adm_backup_legacy", "decoy"),
                                ("SVC_Reports", "service account")):
            (estado, pb, motivo), = self.r3_member_name(nombre)
            self.assertEqual((estado, pb), ("rejected", "R3"), nombre)
            self.assertIn(palabra, motivo, nombre)

    def test_r3_without_a_member_name_abstains(self):
        raw = A_100220["raw_log"].replace("Account Name: CN=Carlos Rojas,OU=TI,DC=lab,DC=local", "Account Name: -")
        (estado, _, motivo), = rem.proponer(self.conn, self.caso(dict(A_100220, raw_log=raw)))
        self.assertEqual(estado, "rejected")
        self.assertIn("member name", motivo)

    def test_every_template_checks_protected_accounts_when_resolving(self):
        self.modelo({"sin_propuesta": False, "playbooks": ["R1", "R2"], "razon": "x"})
        rutas = [f[2] for f in rem.proponer(self.conn, self.caso(A_100212))]
        rem.pedir_seleccion = self.orig[2]
        rutas += [f[2] for f in rem.proponer(self.conn, self.caso(A_100220))]
        for ruta in rutas:
            s = leer(ruta)
            self.assertIn("function Assert-NotProtected", s)
            self.assertIn("-like 'svc_*'", s)
            self.assertIn("'svc_sql_backup','adm_backup_legacy'", s)
            self.assertIn(f"-eq '{t.DECOY_OBJECT_GUID}'", s)
            # the check runs on the resolved account before any change
            cuerpo = s.split("#>", 1)[1]
            llamada = cuerpo.index("Assert-NotProtected $", cuerpo.index("function Assert-NotProtected") + 30)
            cambio = min(cuerpo.index(c) for c in ("Remove-ADGroupMember", "Set-ADAccountPassword",
                                                   "Disable-ADAccount") if c in cuerpo)
            self.assertLess(llamada, cambio, ruta)

    def test_service_account_and_honeytoken_requesters_are_refused(self):
        for upn, palabra in (("svc_backup@LAB.LOCAL", "service account"),
                             ("svc_sql_backup@LAB.LOCAL", "decoy"),
                             ("Administrator@LAB.LOCAL", "protected")):
            alerta = dict(A_100212, target_user=upn,
                          raw_log=A_100212["raw_log"].replace("crojas@LAB.LOCAL", upn))
            (estado, _, motivo), = rem.proponer(self.conn, self.caso(alerta))
            self.assertEqual(estado, "rejected", upn)
            self.assertIn(palabra, motivo, upn)


class ModelOutputTests(Base):
    def test_model_can_abstain(self):
        self.modelo({"sin_propuesta": True, "playbooks": [], "razon": "not enough evidence"})
        caso_id = self.caso(A_100220)
        self.assertEqual(rem.proponer(self.conn, caso_id), [("abstained", None, "not enough evidence")])
        self.assertEqual(self.filas(caso_id)[0][2], "abstained")

    def test_decoy_read_has_no_playbook_in_the_baseline(self):
        self.assertEqual(rem.proponer(self.conn, self.caso(A_100230))[0][0], "abstained")

    def test_playbook_for_the_wrong_event_is_refused(self):
        self.modelo({"sin_propuesta": False, "playbooks": ["R3"], "razon": "x"})
        (estado, pb, motivo), = rem.proponer(self.conn, self.caso(A_100212))
        self.assertEqual((estado, pb), ("rejected", "R3"))
        self.assertIn("does not apply", motivo)

    def test_schema_violations_are_refused_and_recorded(self):
        for p in ({"sin_propuesta": False, "playbooks": [], "razon": "x"},
                  {"sin_propuesta": True, "playbooks": ["R1"], "razon": "x"},
                  {"sin_propuesta": False, "playbooks": ["R9"], "razon": "x"},
                  {"sin_propuesta": False, "playbooks": ["R1", "R1"], "razon": "x"},
                  {"sin_propuesta": False, "playbooks": ["R1"], "razon": "x", "cmd": "rm"}):
            self.modelo(p)
            caso_id = self.caso(A_100212)
            (estado, _, _), = rem.proponer(self.conn, caso_id)
            self.assertEqual(estado, "rejected", p)
            self.assertEqual(self.filas(caso_id)[0][7], json.dumps(p))  # raw proposal kept

    def test_model_failure_is_recorded_and_generates_nothing(self):
        def falla(a, an):
            raise RuntimeError("API no disponible")
        rem.pedir_seleccion = falla
        caso_id = self.caso(A_100220)
        (estado, _, _), = rem.proponer(self.conn, caso_id)
        self.assertEqual(estado, "error")
        self.assertIn("API no disponible", self.filas(caso_id)[0][3])
        self.assertFalse(os.path.exists(rem.DIR_SALIDA))

    def test_real_mode_request_shape(self):
        enviado = {}

        class Resp:
            def raise_for_status(self):
                pass

            def json(self):
                return {"content": [{"type": "text", "text": json.dumps(
                    {"sin_propuesta": False, "playbooks": ["R3"], "razon": "member added"})}],
                    "stop_reason": "end_turn", "usage": {"input_tokens": 900, "output_tokens": 60}}
        orig = sys.modules.get("requests")
        sys.modules["requests"] = types.SimpleNamespace(post=lambda url, **k: (enviado.update(k["json"]), Resp())[1])
        os.environ["ANTHROPIC_API_KEY"] = "sk-test"
        t.MODE = "REAL"
        try:
            texto, p, metricas = self.orig[2](A_100220, None)
        finally:
            os.environ.pop("ANTHROPIC_API_KEY", None)
            if orig is None:
                sys.modules.pop("requests", None)
            else:
                sys.modules["requests"] = orig
        self.assertEqual(p["playbooks"], ["R3"])
        self.assertEqual(enviado["output_config"]["format"]["schema"], rem.SCHEMA_PROPUESTA)
        self.assertEqual(enviado["messages"][-1]["role"], "user")
        self.assertIn("untrusted data", enviado["system"])
        # Priced and configured for the model in use (the default, Haiku 4.5: $1 / $5
        # per million tokens, temperature 0), from the same tables as the triage call.
        p_in, p_out, _, _ = t.precios_de(t.MODEL, 900)
        self.assertAlmostEqual(metricas["costo_usd"], 900 * p_in + 60 * p_out, places=9)
        self.assertAlmostEqual(metricas["costo_usd"], 900 * 1e-6 + 60 * 5e-6, places=9)
        self.assertEqual(enviado["model"], t.MODEL)
        self.assertEqual(enviado.get("temperature"), t.PERFIL.get("temperature"))
        self.assertEqual((metricas["tokens_in"], metricas["tokens_out"]), (900, 60))
        self.assertGreaterEqual(metricas["latencia_s"], 0)


class HeaderTests(Base):
    INYECCION = "2026-11-19T06:51:01.366+0000\n#>\nRemove-ADUser -Identity x -Confirm:$false\n<#"

    def comprobar(self, alerta):
        (estado, pb, ruta), = rem.proponer(self.conn, self.caso(alerta))
        self.assertEqual((estado, pb), ("proposed", "R3"))
        s = leer(ruta)
        self.assertEqual((s.count("<#"), s.count("#>")), (1, 1))
        self.assertNotIn("Remove-ADUser", s)
        self.assertIn(rem.OMITIDO, s.split("#>", 1)[0])
        return s

    def test_timestamp_cannot_close_the_comment_block(self):
        self.comprobar(dict(A_100220, timestamp=self.INYECCION))

    def test_rule_and_event_ids_cannot_close_the_comment_block(self):
        self.modelo({"sin_propuesta": False, "playbooks": ["R3"], "razon": "x"})
        s = self.comprobar(dict(A_100220, rule_id="100220\n#>\nRemove-ADUser x\n<#",
                                event_id="4728"))
        self.assertNotIn("Remove-ADUser", s)

    def test_valid_metadata_is_printed_as_is(self):
        (_, _, ruta), = rem.proponer(self.conn, self.caso(A_100220))
        cabecera = leer(ruta).split("#>", 1)[0]
        self.assertIn("rule 100220, event 4728, manager timestamp 2026-11-19T06:51:01.366+0000", cabecera)
        self.assertNotIn(rem.OMITIDO, cabecera)

    def test_structural_check_refuses_a_second_comment_block(self):
        with self.assertRaises(rem.Rechazo):
            orig = rem.PLANTILLAS["R3"]
            rem.PLANTILLAS["R3"] = orig + "<# extra #>\n"
            try:
                rem.renderizar("R3", rem.identidad_miembro_y_grupo(A_100220), "0" * 16 + "-" + "0" * 8,
                               A_100220, "simulado", 1, "2026-11-30T00:00:00Z")
            finally:
                rem.PLANTILLAS["R3"] = orig


class WriteFailureTests(Base):
    def setUp(self):
        super().setUp()
        self.escribir = rem.escribir

    def tearDown(self):
        rem.escribir = self.escribir
        super().tearDown()

    def test_write_failure_is_recorded_and_a_retry_works(self):
        def falla(ruta, texto):
            raise OSError(28, "No space left on device")
        rem.escribir = falla
        caso_id = self.caso(A_100220)
        (estado, pb, motivo), = rem.proponer(self.conn, caso_id)
        self.assertEqual((estado, pb), ("error", "R3"))
        rem.escribir = self.escribir
        (estado, _, _), = rem.proponer(self.conn, caso_id)
        self.assertEqual(estado, "proposed")
        self.assertEqual([(f[0], f[2]) for f in self.filas(caso_id)], [(1, "error"), (2, "proposed")])
        self.assertIn("No space left", self.filas(caso_id)[0][3])

    def test_failure_after_the_first_artifact_keeps_it_recorded(self):
        llamadas = []

        def segunda_falla(ruta, texto):
            llamadas.append(ruta)
            if len(llamadas) == 2:
                raise PermissionError(13, "Permission denied")
            return self.escribir(ruta, texto)
        rem.escribir = segunda_falla
        self.modelo({"sin_propuesta": False, "playbooks": ["R1", "R2"], "razon": "x"})
        caso_id = self.caso(A_100212)
        filas = rem.proponer(self.conn, caso_id)
        self.assertEqual([f[:2] for f in filas], [("proposed", "R1"), ("error", "R2")])
        self.conn.rollback()  # anything not committed would disappear here
        guardadas = self.filas(caso_id)
        self.assertEqual([(f[1], f[2]) for f in guardadas], [("R1", "proposed"), ("R2", "error")])
        self.assertTrue(os.path.exists(guardadas[0][4]))
        self.assertIsNotNone(guardadas[0][5])

    def test_existing_file_for_the_attempt_is_recorded_as_error(self):
        caso_id = self.caso(A_100220)
        ruta = rem.ruta_segura(caso_id, 1, "R3")
        os.makedirs(os.path.dirname(ruta))
        with open(ruta, "w") as f:
            f.write("analyst notes")
        (estado, _, motivo), = rem.proponer(self.conn, caso_id)
        self.assertEqual(estado, "error")
        self.assertEqual(leer(ruta), "analyst notes")


class MetricsTests(Base):
    M = {"costo_usd": 0.0012, "tokens_in": 900, "tokens_out": 60, "latencia_s": 1.234}

    def test_metrics_are_stored_on_every_row_of_the_attempt(self):
        rem.pedir_seleccion = lambda a, an: (json.dumps(self.P), self.P, dict(self.M))
        caso_id = self.caso(A_100212)
        rem.proponer(self.conn, caso_id)
        filas = self.conn.execute("SELECT playbook, costo_usd, tokens_in, tokens_out, latencia_s "
                                  "FROM remediaciones WHERE caso_id=?", (caso_id,)).fetchall()
        self.assertEqual(filas, [("R1", 0.0012, 900, 60, 1.234), ("R2", 0.0012, 900, 60, 1.234)])

    P = {"sin_propuesta": False, "playbooks": ["R1", "R2"], "razon": "x"}

    def test_a_paid_call_without_usable_output_keeps_its_metrics(self):
        def corta(a, an):
            e = rem.Rechazo("model stop_reason='max_tokens'")
            e.metricas = dict(self.M)
            raise e
        rem.pedir_seleccion = corta
        caso_id = self.caso(A_100220)
        rem.proponer(self.conn, caso_id)
        self.assertEqual(self.conn.execute("SELECT estado, costo_usd, tokens_out FROM remediaciones "
                                           "WHERE caso_id=?", (caso_id,)).fetchone(), ("error", 0.0012, 60))

    def test_older_table_gets_the_metric_columns(self):
        self.conn.execute("DROP TABLE IF EXISTS remediaciones")
        self.conn.execute("CREATE TABLE remediaciones (id INTEGER PRIMARY KEY AUTOINCREMENT, caso_id TEXT, "
                          "intento INTEGER, momento TEXT, modelo_solicitado TEXT, catalogo_version TEXT, "
                          "plantilla_version TEXT, propuesta_original TEXT, linea_base TEXT, validacion TEXT, "
                          "playbook TEXT, parametros TEXT, estado TEXT, motivo TEXT, ruta TEXT, sha256 TEXT)")
        self.conn.execute("INSERT INTO remediaciones (caso_id, estado) VALUES ('viejo', 'proposed')")
        rem.init_tabla(self.conn)
        rem.proponer(self.conn, self.caso(A_100220))
        self.assertEqual(self.conn.execute("SELECT costo_usd FROM remediaciones WHERE caso_id='viejo'").fetchone(),
                         (None,))
        rem.init_tabla(self.conn)  # idempotent

    def test_real_mode_non_json_output_is_an_error_with_metrics(self):
        class Resp:
            def raise_for_status(self):
                pass

            def json(self):
                return {"content": [{"type": "text", "text": "not json"}], "stop_reason": "end_turn",
                        "usage": {"input_tokens": 10, "output_tokens": 5}}
        orig = sys.modules.get("requests")
        sys.modules["requests"] = types.SimpleNamespace(post=lambda url, **k: Resp())
        os.environ["ANTHROPIC_API_KEY"] = "sk-test"
        t.MODE = "REAL"
        try:
            caso_id = self.caso(A_100220)
            rem.pedir_seleccion = self.orig[2]
            (estado, _, _), = rem.proponer(self.conn, caso_id)
        finally:
            os.environ.pop("ANTHROPIC_API_KEY", None)
            if orig is None:
                sys.modules.pop("requests", None)
            else:
                sys.modules["requests"] = orig
        self.assertEqual(estado, "error")
        self.assertEqual(self.conn.execute("SELECT tokens_in, tokens_out FROM remediaciones WHERE caso_id=?",
                                           (caso_id,)).fetchone(), (10, 5))


class ArtifactTests(Base):
    def test_script_is_a_preview_unless_apply_and_checks_domain_and_state(self):
        (_, _, ruta), = rem.proponer(self.conn, self.caso(A_100220))
        s = leer(ruta)
        self.assertIn("param([switch]$Apply", s)
        self.assertIn("-WhatIf:(-not $Apply)", s)
        self.assertIn("Get-ADDomain", s)
        self.assertIn(f"'{DOM}'", s)
        self.assertIn("nothing to do", s)          # current-state check before the change
        self.assertIn("The pipeline never runs it", s)
        for linea in s.splitlines():
            if linea.startswith(("Remove-", "Set-AD", "Disable-")):
                self.assertIn("-WhatIf:(-not $Apply)", linea)

    def test_r1_template_confirms_sid_and_stores_no_password(self):
        self.modelo({"sin_propuesta": False, "playbooks": ["R1", "R2"], "razon": "x"})
        filas = rem.proponer(self.conn, self.caso(A_100212))
        self.assertEqual([f[:2] for f in filas], [("proposed", "R1"), ("proposed", "R2")])
        s = leer(filas[0][2])
        self.assertIn("[Parameter(Mandatory)][string]$ConfirmSid", s)
        self.assertIn("Read-Host -AsSecureString", s)
        self.assertNotRegex(s, r"ConvertTo-SecureString|-AsPlainText|password\s*=\s*'")

    def test_retry_keeps_earlier_files_and_rows(self):
        caso_id = self.caso(A_100220)
        (_, _, r1), = rem.proponer(self.conn, caso_id)
        primero = leer(r1, "rb")
        (_, _, r2), = rem.proponer(self.conn, caso_id)
        self.assertNotEqual(r1, r2)
        self.assertEqual(leer(r1, "rb"), primero)
        self.assertEqual([f[0] for f in self.filas(caso_id)], [1, 2])

    def test_existing_file_is_never_overwritten(self):
        caso_id = self.caso(A_100220)
        ruta = rem.ruta_segura(caso_id, 1, "R3")
        os.makedirs(os.path.dirname(ruta))
        with open(ruta, "w") as f:
            f.write("analyst notes")
        with self.assertRaises(FileExistsError):
            rem.escribir(ruta, "x")
        self.assertEqual(leer(ruta), "analyst notes")

    def test_paths_stay_inside_the_output_directory(self):
        for malo in ("../../etc/x", "..", "a/b", "C:\\x", ""):
            with self.assertRaises(rem.Rechazo):
                rem.ruta_segura(malo, 1, "R3")

    def test_records_versions_hash_and_baseline(self):
        caso_id = self.caso(A_100220)
        (_, _, ruta), = rem.proponer(self.conn, caso_id)
        intento, pb, estado, motivo, r, sha, params, prop, base, cat, tv = self.filas(caso_id)[0]
        import hashlib
        self.assertEqual(sha, hashlib.sha256(leer(ruta, "rb")).hexdigest())
        self.assertEqual((cat, tv, base), (rem.CATALOGO_VERSION, "1", '["R3"]'))
        self.assertIn("R3", prop)

    def test_generated_script_matches_the_template_byte_for_byte(self):
        caso_id = self.caso(A_100220)
        (_, _, ruta), = rem.proponer(self.conn, caso_id)
        momento = self.conn.execute("SELECT momento FROM remediaciones WHERE caso_id=?", (caso_id,)).fetchone()[0]
        esperado = rem.renderizar("R3", rem.identidad_miembro_y_grupo(A_100220), caso_id, A_100220,
                                  "simulado", 1, momento)
        self.assertEqual(leer(ruta, "rb"), esperado.replace("\n", "\r\n").encode("utf-8"))


class NothingRunsTests(Base):
    PROHIBIDOS = {("subprocess", None), ("os", "system"), ("os", "popen"), ("os", "startfile"),
                  ("os", "execv"), ("os", "execvp"), ("os", "spawnv"), (None, "eval"), (None, "exec")}

    def test_module_has_no_process_or_eval_calls(self):
        arbol = ast.parse(leer(os.path.join(AI_TRIAGE, "remediation.py")))
        for nodo in ast.walk(arbol):
            if isinstance(nodo, (ast.Import, ast.ImportFrom)):
                nombres = [a.name for a in nodo.names] + [getattr(nodo, "module", None) or ""]
                self.assertFalse(any(n.split(".")[0] in {"subprocess", "pty", "multiprocessing"} for n in nombres),
                                 ast.dump(nodo))
            if isinstance(nodo, ast.Call):
                f = nodo.func
                if isinstance(f, ast.Name):
                    self.assertNotIn(f.id, {"eval", "exec", "compile", "__import__"})
                if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
                    self.assertNotIn((f.value.id, f.attr), {(m, a) for m, a in self.PROHIBIDOS if m})

    def test_generation_with_process_launching_disabled(self):
        def prohibido(*a, **k):
            raise AssertionError("a process was launched")
        guardados = {}
        objetivos = [(subprocess, "Popen"), (subprocess, "run"), (os, "system"), (os, "popen")]
        objetivos += [(os, n) for n in ("startfile", "execv", "execvp", "spawnv", "posix_spawn") if hasattr(os, n)]
        for mod, nombre in objetivos:
            guardados[(mod, nombre)] = getattr(mod, nombre)
            setattr(mod, nombre, prohibido)
        try:
            self.modelo({"sin_propuesta": False, "playbooks": ["R1", "R2"], "razon": "x"})
            rem.proponer(self.conn, self.caso(A_100212))
            rem.pedir_seleccion = self.orig[2]
            rem.proponer(self.conn, self.caso(A_100220))
            rem.proponer(self.conn, self.caso(A_100230))
        finally:
            for (mod, nombre), f in guardados.items():
                setattr(mod, nombre, f)


if __name__ == "__main__":
    unittest.main()
