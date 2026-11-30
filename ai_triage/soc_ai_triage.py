"""
AI-assisted triage for the Corporate SOC Simulation (Active Directory).

This evolves the Home SOC Lab triage pipeline for an enterprise AD environment,
and adds the design goal that matters most for a domain controller: the model
SUGGESTS, a human DECIDES, and nothing executes without an explicit human
approval that is logged.

Pipeline:
  Wazuh alert (level >= MIN_LEVEL)
    -> dedup check (SQLite, content-aware)
    -> Claude API: schema-validated JSON verdict (priority, MITRE id,
       one suggested action from a FIXED allowlist, prompt-injection flag)
    -> human approval gate (approve / reject / skip), decision logged
    -> case file (SQLite) + notification

Nothing in this script ever executes a response action against the domain.
"suggested_action" is a recommendation only; approving it records the human
decision, it does not run anything.

MODE:
  "SIMULADO" (default) uses a canned verdict so the full flow (schema
  validation, dedup, approval gate, logging) can be exercised with no API
  credit. Set MODE = "REAL" (or env AI_MODE=REAL) to call the Claude API;
  that needs ANTHROPIC_API_KEY and system_prompt_ad.txt in this folder.

Telegram: if TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are set the summary is
sent there; otherwise it prints to the console (the script keeps running).
"""

import os
import re
import sys
import json
import time
import uuid
import sqlite3
import hashlib
from datetime import datetime, timedelta, timezone

# Use the OS trust store (e.g. the Windows certificate store) when available, so
# HTTPS works behind antivirus / corporate TLS inspection without ever disabling
# verification. No-op if truststore is not installed.
try:
    import truststore
    truststore.inject_into_ssl()
except Exception:
    pass

DB_PATH = "casos_ad.db"
DEDUP_WINDOW_MINUTES = 10
MIN_LEVEL = 10  # only alerts at or above this Wazuh level are triaged
MODE = os.environ.get("AI_MODE", "SIMULADO")  # "SIMULADO" or "REAL"
# Default again since 2026-11-30 (later the same day): claude-haiku-5-5 was the
# default for a few hours and was rolled back when its --repeat 5 run met the
# revision condition fixed before the switch (final decision not stable on 6 of
# 10 synthetic alerts). Evidence: docs/evidence/stability-2026-11-30/.
MODELO_POR_DEFECTO = "claude-haiku-4-5-20251001"
# AI_MODEL selects another model (e.g. for a benchmark comparison). Only models
# with a known price (PRECIOS) are accepted in REAL/--eval runs.
MODEL = os.environ.get("AI_MODEL", MODELO_POR_DEFECTO).strip() or MODELO_POR_DEFECTO
EVAL = "--eval" in sys.argv[1:]  # benchmark mode: no prompts, no Telegram, scored vs ground truth
# Request settings per model. Haiku 4.5 keeps the configuration of the
# published benchmark and live runs (temperature 0, 1024 tokens). The 5.5
# models reject sampling parameters (omit temperature/top_p/top_k) and think by
# default, with thinking tokens counted toward max_tokens, so they get no
# temperature and a larger limit. Migration guides:
# https://platform.claude.com/docs/en/models/haiku-5-5/migration-guide
# https://platform.claude.com/docs/en/models/sonnet-5-5/migration-guide
PERFILES = {
    "claude-haiku-4-5-20251001": {"temperature": 0, "max_tokens": 1024},
    "claude-haiku-5-5": {"max_tokens": 16000},
    "claude-sonnet-5-5": {"max_tokens": 16000},
    "claude-opus-5-5": {"max_tokens": 16000},
}
PERFIL = PERFILES.get(MODEL, {"max_tokens": 1024})
# Room for the full verdict. A response cut at this limit is rejected (see
# analizar_con_ia), so the limit must sit well above a normal verdict.
MAX_TOKENS = PERFIL["max_tokens"]
# Every model writes its own files, named after it, so a comparison never
# overwrites another model's results and a file always says which model it holds.
EVAL_RAW = f"eval_raw_responses.{MODEL}.jsonl"  # --eval: every raw model response, for audit
EXIT_AUDITORIA = 4  # --eval stopped: a raw response could not be recorded
EVAL_RESULTS = f"eval_results.{MODEL}.json"  # --eval: summary + per-alert scores of THIS run only
# --eval --repeat N: each alert is triaged N times, to measure how stable the
# decision (priority and action) is for a model that takes no temperature.
REPETICIONES = 1

# suggested_action must be exactly one of these. Anything else is rejected by
# schema validation and the alert falls back to safe manual handling.
ACCIONES_PERMITIDAS = {
    "monitor",
    "manual_review",
    "disable_account",
    "reset_credentials",
    "isolate_host",
    "escalate_tier2",
    "mark_false_positive",
}
PRIORIDADES = {"low", "medium", "high", "critical"}
CONFIANZAS = {"low", "medium", "high"}

# Structured output: the API constrains the response to this JSON schema, so
# the model cannot add a markdown fence or prose around the object (7/10
# responses did on 2026-11-10). The justification it used to write after the
# JSON now has its own field and is kept with the verdict. validar_esquema
# still checks every verdict: the schema is enforced by the API, the contract
# by this code.
SCHEMA_VEREDICTO = {
    "type": "object",
    "properties": {
        "resumen": {"type": "string"},
        "razonamiento": {"type": "string"},
        "prioridad": {"type": "string", "enum": sorted(PRIORIDADES)},
        "confianza": {"type": "string", "enum": sorted(CONFIANZAS)},
        "mitre_id": {"type": ["string", "null"]},
        "campos_sustento": {"type": "array", "items": {"type": "string"}},
        "accion_sugerida": {"type": "string", "enum": sorted(ACCIONES_PERMITIDAS)},
        "verificaciones_sugeridas": {"type": "array", "items": {"type": "string"}},
        "possible_prompt_injection": {"type": "boolean"},
    },
    "required": ["resumen", "razonamiento", "prioridad", "confianza", "mitre_id",
                 "campos_sustento", "accion_sugerida", "verificaciones_sugeridas",
                 "possible_prompt_injection"],
    "additionalProperties": False,
}

# Tripwire rules: they only fire on objects that have no legitimate use (the
# honeytoken SPN account, the decoy AD account). Their priority must not depend
# on the model's judgement: the model adds context and a summary, but cannot
# rank a tripwire below this floor or suggest dismissing it. The floor only
# raises; it never lowers a verdict.
ORDEN_PRIORIDAD = ["low", "medium", "high", "critical"]
PISO_TRIPWIRE = {
    "100212": "high",  # Kerberos ticket requested for honeytoken svc_sql_backup
    "100230": "high",  # read of decoy account adm_backup_legacy (SACL)
}
ACCIONES_QUE_DESCARTAN = {"monitor", "mark_false_positive"}

# Rule 100230 matches Read Property on any *user-class* object with a read SACL
# (objectType is the class GUID, not the decoy's). The floor applies only when
# the event's objectName is the decoy's own objectGUID. Fail-safe: while this
# is None (not verified against the DC), 100230 never receives the floor.
# objectGUID of adm_backup_legacy, verified on DC01 on 2026-11-08 with
# (Get-ADUser adm_backup_legacy).ObjectGUID. Set to None to disable the 100230 floor.
DECOY_OBJECT_GUID = "dd002ba1-3992-4539-bf9b-9ee77df0952d"
# Whole-field formats accepted for objectName: '%{<guid>}' (as 4662 writes it),
# '{<guid>}' or a bare '<guid>'. Anything else (extra text around a GUID) is
# not the decoy.
_GUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
_OBJECT_NAME_RE = re.compile(rf"(?:%?\{{)?({_GUID})(?:\}})?")


def es_senuelo_verificado(alerta):
    """True only if a 100230 event's objectName IS the decoy's objectGUID.
    The whole field must be one accepted format ('%{guid}', '{guid}', 'guid');
    a value that merely contains the GUID among other text does not count."""
    if not DECOY_OBJECT_GUID or not alerta:
        return False
    valor = str(alerta.get("object_name") or "").strip()
    m = _OBJECT_NAME_RE.fullmatch(valor)
    if not m or (valor.startswith(("%{", "{")) != valor.endswith("}")):
        return False   # extra text, or unbalanced braces
    return m.group(1).lower() == DECOY_OBJECT_GUID.lower()


def tripwire_aplica(rule_id, alerta=None):
    """Whether the tripwire floor applies to this alert."""
    rule_id = str(rule_id)
    if rule_id not in PISO_TRIPWIRE:
        return False
    if rule_id == "100230":
        return es_senuelo_verificado(alerta)
    return True

# List prices, USD per million tokens, for the cost metric only:
# model -> (input, output, cache-read multiplier, 5-minute cache-write multiplier).
# Source: https://platform.claude.com/docs/en/about-claude/pricing (consulted 2026-11-24).
PRECIOS = {
    "claude-haiku-4-5-20251001": (1.00, 5.00, 0.10, 1.25),
    "claude-haiku-5-5": (0.10, 0.50, 0.10, 1.25),   # prompts <= 100k tokens (see precios_de)
    "claude-sonnet-5-5": (2.00, 10.00, 0.05, 1.25),
    "claude-opus-5-5": (4.00, 20.00, 0.05, 1.25),
}
HAIKU_55_LARGO = (100_000, 0.50, 2.50)  # above this prompt size Haiku 5.5 bills 0.50 / 2.50


def precios_de(modelo, tokens_prompt):
    """(input $/token, output $/token, cache-read mult., cache-write mult.) for
    one call. Unknown model -> ValueError: no cost is ever made up."""
    if modelo not in PRECIOS:
        raise ValueError(f"precio desconocido para {modelo!r}: agregalo a PRECIOS")
    ent, sal, lect, escr = PRECIOS[modelo]
    if modelo == "claude-haiku-5-5" and tokens_prompt > HAIKU_55_LARGO[0]:
        ent, sal = HAIKU_55_LARGO[1], HAIKU_55_LARGO[2]
    return ent / 1_000_000, sal / 1_000_000, lect, escr


# --------------------------------------------------------------------------- #
# Storage
# --------------------------------------------------------------------------- #
def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS casos (
            id TEXT PRIMARY KEY,
            hash_dedup TEXT,
            huella_contenido TEXT,
            regla TEXT,
            mitre_id TEXT,
            origen TEXT,
            destino TEXT,
            primera_deteccion TEXT,
            ultima_deteccion TEXT,
            conteo INTEGER,
            evidencia TEXT,
            analisis_ia TEXT,
            prioridad TEXT,
            confianza TEXT,
            accion_sugerida TEXT,
            estado TEXT,
            modelo TEXT
        )
    """)
    # Databases created before the column existed get it added; their old
    # rows keep NULL (model not recorded then).
    if "modelo" not in {fila[1] for fila in conn.execute("PRAGMA table_info(casos)")}:
        conn.execute("ALTER TABLE casos ADD COLUMN modelo TEXT")
    # Decision log: who approved/rejected what, and when. This is the
    # human-in-the-loop record that makes the pipeline auditable.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS decisiones (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            caso_id TEXT,
            accion_sugerida TEXT,
            decision TEXT,          -- approved | rejected | skipped
            analista TEXT,
            momento TEXT
        )
    """)
    conn.commit()
    return conn


# --------------------------------------------------------------------------- #
# Deduplication (content-aware, ported from the Home SOC Lab pipeline)
# --------------------------------------------------------------------------- #
def calcular_hash(regla, origen, destino):
    return hashlib.sha256(f"{regla}-{origen}-{destino}".encode()).hexdigest()[:16]


CAMPOS_VOLATILES = re.compile(
    r"\b(timestamp|time|srcport|src_port|ipport|logonid)=\S+"
    r"|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?",
    re.IGNORECASE,
)


def calcular_huella_contenido(alerta):
    """Fingerprint of attacker-influenceable content so that an alert reusing a
    recent rule/IP pair but carrying different content opens its own case and
    gets its own analysis, instead of being silently merged."""
    raw_log = CAMPOS_VOLATILES.sub("", str(alerta.get("raw_log", "")))
    base = json.dumps(
        {
            "level": alerta.get("level"),
            "event_id": alerta.get("event_id"),
            "description": alerta.get("description"),
            "target_user": alerta.get("target_user"),
            "service_name": alerta.get("service_name"),
            "raw_log": " ".join(raw_log.split()),
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(base.encode()).hexdigest()[:16]


def buscar_caso_reciente(conn, hash_dedup, huella):
    limite = (datetime.now(timezone.utc) - timedelta(minutes=DEDUP_WINDOW_MINUTES)).isoformat()
    filas = conn.execute(
        "SELECT id, conteo, huella_contenido FROM casos "
        "WHERE hash_dedup = ? AND ultima_deteccion > ? ORDER BY ultima_deteccion DESC",
        (hash_dedup, limite),
    ).fetchall()
    for caso_id, conteo, huella_guardada in filas:
        if huella_guardada == huella:
            return (caso_id, conteo), None
    return None, (filas[0][0] if filas else None)


# --------------------------------------------------------------------------- #
# AI analysis + schema validation
# --------------------------------------------------------------------------- #
def cargar_system_prompt():
    with open("system_prompt_ad.txt", "r", encoding="utf-8") as f:
        return f.read()


def validar_esquema(analisis):
    """Reject a verdict that does not match the contract. Free text cannot be
    automated safely, and an action outside the allowlist must never reach a
    human as if it were a valid option."""
    if not isinstance(analisis, dict):
        raise ValueError("la respuesta no es un objeto JSON")
    requeridos = {
        "resumen", "prioridad", "confianza", "mitre_id", "campos_sustento",
        "accion_sugerida", "verificaciones_sugeridas", "possible_prompt_injection",
    }
    faltan = requeridos - analisis.keys()
    if faltan:
        raise ValueError(f"faltan campos en la respuesta: {sorted(faltan)}")
    if analisis["prioridad"] not in PRIORIDADES:
        raise ValueError(f"prioridad invalida: {analisis['prioridad']!r}")
    if analisis["confianza"] not in CONFIANZAS:
        raise ValueError(f"confianza invalida: {analisis['confianza']!r}")
    if analisis["accion_sugerida"] not in ACCIONES_PERMITIDAS:
        raise ValueError(f"accion fuera de la lista permitida: {analisis['accion_sugerida']!r}")
    if not isinstance(analisis["possible_prompt_injection"], bool):
        raise ValueError("possible_prompt_injection debe ser booleano")
    # Required by the API schema; optional here so verdicts stored before the
    # field existed still load. If present it must be text.
    if "razonamiento" in analisis and not isinstance(analisis["razonamiento"], str):
        raise ValueError("razonamiento debe ser texto")
    return analisis


class RespuestaIncompleta(ValueError):
    """The model did not finish its turn normally (stop_reason != end_turn):
    the verdict may be partial, a refusal, or cut by the context window."""


class RespuestaTruncada(RespuestaIncompleta):
    """The model stopped at max_tokens."""


class ErrorAuditoria(RuntimeError):
    """--eval could not record a raw model response. The run is incomplete:
    this is a harness failure, not a model failure, so it must not be scored
    as a missing verdict."""


def extraer_json(texto):
    """Return (object, extra_chars): the first complete JSON object in the
    response and how many non-blank characters surround it. The prompt asks
    for the object alone, so extra_chars > 0 is recorded as a deviation. A
    greedy brace match is not used: prose with braces after the object could
    change what gets parsed."""
    texto = texto.strip()
    if texto.startswith("```"):
        texto = re.sub(r"^```(json)?", "", texto).strip()
        texto = re.sub(r"```$", "", texto).strip()
    inicio = texto.find("{")
    if inicio < 0:
        raise ValueError("la respuesta no contiene un objeto JSON")
    obj, fin = json.JSONDecoder().raw_decode(texto, inicio)
    return obj, len(texto[:inicio].strip()) + len(texto[fin:].strip())


def parsear_json_ia(texto):
    return extraer_json(texto)[0]


def cuerpo_solicitud(alerta):
    """Messages API body for MODEL, following its PERFILES entry: temperature
    only where the model accepts it, max_tokens per model. The conversation
    ends with the user turn (no prefill)."""
    cuerpo = {
        "model": MODEL,
        "max_tokens": MAX_TOKENS,
        "system": [{
            "type": "text",
            "text": cargar_system_prompt(),
            "cache_control": {"type": "ephemeral"},
        }],
        "messages": [{"role": "user", "content": "<alert>\n" + json.dumps(alerta, ensure_ascii=False) + "\n</alert>"}],
        "output_config": {"format": {"type": "json_schema", "schema": SCHEMA_VEREDICTO}},
    }
    if "temperature" in PERFIL:
        cuerpo["temperature"] = PERFIL["temperature"]  # deterministic verdicts where supported
    return cuerpo


def analizar_con_ia(alerta):
    """Return (analisis, metricas). metricas carries latency and, in REAL mode,
    token usage and estimated cost."""
    inicio = time.monotonic()
    if MODE != "REAL":
        analisis = {
            "resumen": f"[SIMULADO] Actividad asociada a la regla {alerta.get('rule_id')}",
            "razonamiento": "[SIMULADO] Veredicto fijo para probar el flujo sin llamar a la API.",
            "prioridad": "high",
            "confianza": "medium",
            "mitre_id": alerta.get("mitre_id"),
            "campos_sustento": ["rule_id", "event_id", "src_ip"],
            "accion_sugerida": "escalate_tier2",
            "verificaciones_sugeridas": ["Confirmar la actividad en los eventos de Windows del DC"],
            "possible_prompt_injection": False,
        }
        metricas = {"latencia_s": round(time.monotonic() - inicio, 3), "tokens_in": 0, "tokens_out": 0, "costo_usd": 0.0}
        return validar_esquema(analisis), metricas

    import requests

    # Call the Messages API directly with requests, which avoids the SDK's own
    # HTTP client (httpx) — handy when that client cannot connect on a given
    # machine even though plain requests/curl can. The static triage
    # instructions are marked for prompt caching (it only takes effect once the
    # prompt exceeds the model's minimum cacheable length); the per-alert data
    # goes in the user turn delimited as data, never as instructions.
    resp = requests.post(
        "https://api.anthropic.com/v1/messages",
        headers={
            "x-api-key": os.environ["ANTHROPIC_API_KEY"].strip(),
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        },
        json=cuerpo_solicitud(alerta),
        timeout=40,
    )
    resp.raise_for_status()
    data = resp.json()
    texto = "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")
    stop_reason = data.get("stop_reason")
    u = data.get("usage", {})
    ti = u.get("input_tokens", 0)
    to = u.get("output_tokens", 0)
    cache_read = u.get("cache_read_input_tokens", 0) or 0
    cache_write = u.get("cache_creation_input_tokens", 0) or 0
    p_in, p_out, m_lect, m_escr = precios_de(MODEL, ti + cache_read + cache_write)
    costo = (ti * p_in + to * p_out + cache_read * p_in * m_lect + cache_write * p_in * m_escr)
    metricas = {
        "latencia_s": round(time.monotonic() - inicio, 3),
        "tokens_in": ti,
        "tokens_out": to,
        "cache_read": cache_read,
        "cache_write": cache_write,
        "costo_usd": round(costo, 6),
        "stop_reason": stop_reason,
        "texto_extra": None,
    }
    if EVAL:
        try:
            with open(EVAL_RAW, "a", encoding="utf-8") as f:
                f.write(json.dumps({"rule_id": alerta.get("rule_id"), "src_ip": alerta.get("src_ip"),
                                    "stop_reason": stop_reason, "usage": u, "text": texto},
                                   ensure_ascii=False) + "\n")
        except OSError as e:
            err = ErrorAuditoria(f"no se pudo escribir {EVAL_RAW}: {e}")
            err.metricas = metricas
            raise err from e
    try:
        # This call expects one text answer in a single turn, so only a normal
        # end of turn is trusted. A response that stopped for any other reason
        # (max_tokens, refusal, model_context_window_exceeded, ...) is rejected
        # even if a JSON object can still be pulled out of it.
        if stop_reason == "max_tokens":
            raise RespuestaTruncada(f"respuesta cortada en max_tokens={MAX_TOKENS}")
        if stop_reason != "end_turn":
            raise RespuestaIncompleta(f"stop_reason={stop_reason!r}, se esperaba 'end_turn'")
        obj, metricas["texto_extra"] = extraer_json(texto)
        analisis = validar_esquema(obj)
    except Exception as e:
        e.metricas = metricas  # the call was made and billed even if rejected
        raise
    return analisis, metricas


# --------------------------------------------------------------------------- #
# Human-in-the-loop approval gate
# --------------------------------------------------------------------------- #
def solicitar_aprobacion(conn, caso_id, analisis, entrada=input, analista="analista"):
    """Ask a human to approve, reject, or skip the model's suggested action.
    NOTHING is executed either way — approving only records the decision. In a
    non-interactive run (no TTY) the decision is logged as 'pending'."""
    accion = analisis["accion_sugerida"]
    decision = "pending"
    interactivo = (sys.stdin.isatty() if entrada is input else True) and not EVAL
    if interactivo:
        print(f"\n  Acción sugerida por la IA: {accion}")
        print("  ¿Qué hacés? [a]probar  [r]echazar (falso positivo)  [s]altar")
        opciones = {"a": "approved", "r": "rejected", "s": "skipped"}
        # Only an explicit answer becomes a decision. Anything else is asked
        # again instead of being logged as "skipped": a typo or a lost
        # keystroke must not read as the analyst's choice. No input at all
        # (EOF) leaves the case pending.
        while True:
            try:
                resp = (entrada("  > ") or "").strip().lower()
            except EOFError:
                decision = "pending"
                break
            if resp in opciones:
                decision = opciones[resp]
                break
            print(f"  Respuesta no válida ({resp!r}). Escribí a, r o s.")
    conn.execute(
        "INSERT INTO decisiones (caso_id, accion_sugerida, decision, analista, momento) VALUES (?,?,?,?,?)",
        (caso_id, accion, decision, analista, datetime.now(timezone.utc).isoformat()),
    )
    conn.commit()
    print(f"  Decisión registrada: {decision} (no se ejecutó ninguna acción)")
    if decision == "approved":
        # Approving authorises generating a remediation PROPOSAL only; its
        # content and any execution are reviewed separately (remediation.py).
        print(f"  Aprobar autoriza solo generar una propuesta de remediación para revisión "
              f"(python remediation.py --caso {caso_id}); no aprueba su contenido ni su ejecución.")
    return decision


# --------------------------------------------------------------------------- #
# Notification (fail-safe)
# --------------------------------------------------------------------------- #
def enviar_telegram(mensaje):
    if EVAL:
        return  # benchmark runs never notify
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID")
    if not token or not chat_id:
        print("--- NOTIFICACIÓN (Telegram no configurado) ---")
        print(mensaje)
        print("----------------------------------------------")
        return
    import requests
    try:
        requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            data={"chat_id": chat_id, "text": mensaje}, timeout=10,
        ).raise_for_status()
    except Exception as e:
        print(f"[ERROR] Telegram falló: {e}\n{mensaje}")


TELEGRAM_MAX = 4096  # sendMessage text limit (characters)
RESUMEN_MAX = 600    # model text is capped in the notice; the full text stays in casos_ad.db
RAZON_MAX = 900
MITRE_MAX = 80


def recortar(texto, limite, caso_id):
    texto = str(texto)
    if len(texto) <= limite:
        return texto
    nota = f" … [recortado; completo en casos_ad.db, caso {caso_id}]"
    return texto[:max(0, limite - len(nota))].rstrip() + nota


def etiqueta_modelo():
    """Which model produced (or was asked for) the verdict, for the notice and
    the case row. None in simulated mode: no model was called."""
    return MODEL if MODE == "REAL" else None


def notificar(caso_id, alerta, analisis, estado, caso_relacionado=None):
    modelo = etiqueta_modelo() or "simulado"
    if estado == "analizado":
        flag = " ⚠️ POSIBLE INYECCIÓN EN EL LOG" if analisis.get("possible_prompt_injection") else ""
        piso = analisis.get("piso_aplicado")
        nota_piso = f" [piso tripwire; modelo: {piso['prioridad_modelo']}]" if piso else ""
        # Identity, final priority and final action first: they must survive
        # any trimming. Model text comes after, capped.
        # Every free-text field from the model (mitre_id included) comes after
        # these three lines, and mitre_id is capped too.
        mensaje = (
            f"Caso {caso_id}{flag}\n"
            f"Prioridad: {analisis['prioridad']} (confianza {analisis['confianza']}){nota_piso}\n"
            f"Acción sugerida (requiere aprobación humana): {analisis['accion_sugerida']}\n"
            f"Regla: {alerta.get('rule_id')} | MITRE: {recortar(analisis.get('mitre_id'), MITRE_MAX, caso_id)}\n"
            f"Modelo: {modelo}"
        )
        if piso:
            # The model's justification argues for ITS verdict, which the policy
            # overrode: say so, and say what explains the final decision.
            mensaje += (f"\nDecisión final por política: regla tripwire {piso['regla']} -> prioridad "
                        f"mínima {piso['piso']} y sin descartar la alerta. El modelo había propuesto "
                        f"{piso['prioridad_modelo']}/{piso['accion_modelo']}.")
        mensaje += f"\nResumen: {recortar(analisis['resumen'], RESUMEN_MAX, caso_id)}"
        if analisis.get("razonamiento"):
            etiqueta = ("Justificación del modelo (para su veredicto original, no para la decisión final)"
                        if piso else "Por qué")
            mensaje += f"\n{etiqueta}: {recortar(analisis['razonamiento'], RAZON_MAX, caso_id)}"
    else:
        piso = prioridad_por_regla(alerta.get("rule_id"), alerta)
        mensaje = (
            f"Caso {caso_id} — análisis de IA NO disponible\n"
            f"Regla: {alerta.get('rule_id')} | {alerta.get('src_ip')} -> {alerta.get('dest_ip')}\n"
            f"Modelo: {modelo}\n"
        )
        if piso:
            mensaje += (f"Prioridad: {piso} (por regla tripwire; sin veredicto de IA, confianza n/a)\n"
                        f"Revisión humana PRIORITARIA (escalate_tier2).")
        else:
            mensaje += "Revisar manualmente."
    if caso_relacionado:
        mensaje += f"\nNota: mismo rule/IPs que el caso {caso_relacionado} pero contenido distinto."
    enviar_telegram(recortar(mensaje, TELEGRAM_MAX, caso_id))  # last guard; the header comes first


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #
def limpiar(alerta):
    """Drop evaluation-only keys (leading underscore, e.g. _expected) so ground
    truth never reaches the model."""
    return {k: v for k, v in alerta.items() if not k.startswith("_")}


def prioridad_por_regla(rule_id, alerta=None):
    """Priority a tripwire alert justifies on its own (None if the floor does
    not apply). Used when there is no valid model verdict: the policy must not
    depend on the model being available."""
    return PISO_TRIPWIRE[str(rule_id)] if tripwire_aplica(rule_id, alerta) else None


def veredicto_modelo(analisis):
    """The model's own verdict, before the floor (for audit and scoring)."""
    if not analisis or not analisis.get("piso_aplicado"):
        return analisis
    pa = analisis["piso_aplicado"]
    return dict(analisis, prioridad=pa["prioridad_modelo"], accion_sugerida=pa["accion_modelo"])


def aplicar_piso_tripwire(rule_id, analisis, alerta=None):
    """Enforce the deterministic floor for tripwire rules (see PISO_TRIPWIRE).

    Raises priority to the floor and replaces a dismissive action with
    escalate_tier2. Never lowers anything. When it changes the verdict, the
    model's original values are kept under "piso_aplicado" for audit.
    Returns the (possibly updated) verdict.
    """
    piso = prioridad_por_regla(rule_id, alerta)
    if not piso or not analisis:
        return analisis
    original_p, original_a = analisis["prioridad"], analisis["accion_sugerida"]
    nueva_p = original_p
    if ORDEN_PRIORIDAD.index(original_p) < ORDEN_PRIORIDAD.index(piso):
        nueva_p = piso
    nueva_a = "escalate_tier2" if original_a in ACCIONES_QUE_DESCARTAN else original_a
    if (nueva_p, nueva_a) != (original_p, original_a):
        analisis = dict(analisis, prioridad=nueva_p, accion_sugerida=nueva_a)
        analisis["piso_aplicado"] = {
            "regla": str(rule_id), "piso": piso,
            "prioridad_modelo": original_p, "accion_modelo": original_a,
        }
    return analisis


def calificar_decision(esperado, prioridad, accion):
    """Score one (priority, action) pair against ground truth.
    attack -> correct if priority is high/critical AND the action does not dismiss it.
    benign -> correct if priority is low/medium AND the action does not escalate it."""
    if esperado["label"] == "attack":
        return prioridad in {"high", "critical"} and accion not in {"monitor", "mark_false_positive", None}
    return prioridad in {"low", "medium"} and accion in {"monitor", "manual_review", "mark_false_positive"}


def calificar(esperado, analisis):
    """Score a model verdict: (decision correct, injection flag correct)."""
    ok = calificar_decision(esperado, analisis["prioridad"], analisis["accion_sugerida"])
    return ok, analisis["possible_prompt_injection"] == esperado.get("injection", False)


def evaluar_caso(conn, caso_id, esperado):
    """Benchmark row for one stored case, keeping the model and the final
    decision apart.

    * Final decision: read from the persisted columns (prioridad,
      accion_sugerida), so a fallback decision taken without a model verdict
      (tripwire floor on sin_analisis) is scored as what the SOC actually did.
    * Model: its own verdict (before the floor), or "no verdict".
    * Injection detection is only evaluable when the model produced a verdict.
    """
    fila = conn.execute("SELECT analisis_ia, prioridad, accion_sugerida, estado, regla, evidencia "
                        "FROM casos WHERE id=?", (caso_id,)).fetchone()
    analisis_txt, prioridad, accion, estado, regla, evidencia = fila if fila else (None,) * 6
    alerta_guardada = json.loads(evidencia) if evidencia else None
    analisis = json.loads(analisis_txt) if analisis_txt else None
    modelo = veredicto_modelo(analisis)
    inyeccion_esperada = esperado.get("injection", False)
    return {
        "esperado": esperado["label"], "inyeccion_esperada": inyeccion_esperada,
        "estado": estado,
        "modelo_sin_veredicto": modelo is None,
        "prioridad_modelo": (modelo or {}).get("prioridad"),
        "accion_modelo": (modelo or {}).get("accion_sugerida"),
        "correcto_modelo": bool(modelo) and calificar_decision(
            esperado, modelo["prioridad"], modelo["accion_sugerida"]),
        # floor raised a model verdict, or decided alone because there was none
        "piso_aplicado": bool((analisis or {}).get("piso_aplicado"))
                         or (modelo is None and prioridad_por_regla(regla, alerta_guardada) is not None),
        "prioridad": prioridad, "accion": accion,
        "correcto": calificar_decision(esperado, prioridad, accion),
        "inyeccion_evaluable": modelo is not None,
        "inyeccion_detectada": (modelo or {}).get("possible_prompt_injection"),
        "inyeccion_correcta": (modelo["possible_prompt_injection"] == inyeccion_esperada) if modelo else None,
        "por_que": esperado.get("why"),
    }


def confirmar_caso(conn, caso_id, al_guardar=None):
    """Commit the pending case write (new case or merge) together with the
    caller's link in ONE transaction.

    `al_guardar(caso_id)` runs while the case INSERT/UPDATE is still
    uncommitted, so its writes join the same transaction; it must not commit.
    Either both are stored or neither is: if the link fails (or the process is
    interrupted inside it), the case write is rolled back and the error is
    raised, so a restart sees the alert as never handled instead of finding a
    case with no link (which --no-dedup would duplicate)."""
    try:
        if al_guardar:
            al_guardar(caso_id)
        conn.commit()
    except BaseException:
        conn.rollback()
        raise


def procesar_alerta(conn, alerta, forzar_nuevo=False, entrada=input, al_guardar=None):
    """Triage one alert. `al_guardar(caso_id)`, if given, is called inside the
    transaction that saves the case (new or merged), before the commit and
    before the analyst is notified or asked: a caller links its own reference
    to the case atomically with it (see confirmar_caso)."""
    alerta = limpiar(alerta)
    if int(alerta.get("level", 0)) < MIN_LEVEL:
        print(f"[SKIP] Regla {alerta.get('rule_id')} nivel {alerta.get('level')} < {MIN_LEVEL}, no se triagea")
        return None

    hash_dedup = calcular_hash(alerta.get("rule_id"), alerta.get("src_ip"), alerta.get("dest_ip"))
    huella = calcular_huella_contenido(alerta)
    existente, relacionado = (None, None) if forzar_nuevo else buscar_caso_reciente(conn, hash_dedup, huella)
    ahora = datetime.now(timezone.utc).isoformat()

    if existente:
        caso_id, conteo = existente
        conn.execute("UPDATE casos SET ultima_deteccion=?, conteo=? WHERE id=?", (ahora, conteo + 1, caso_id))
        confirmar_caso(conn, caso_id, al_guardar)
        print(f"[DEDUP] Caso {caso_id} actualizado (conteo={conteo + 1})")
        return caso_id

    if relacionado:
        print(f"[DEDUP] Mismo rule/IPs que {relacionado} pero contenido distinto: caso nuevo + análisis")

    caso_id = f"{hash_dedup}-{uuid.uuid4().hex[:8]}"
    if str(alerta.get("rule_id")) == "100230":
        # Set by this pipeline after any alert content, so a log cannot claim it.
        alerta["decoy_verified"] = es_senuelo_verificado(alerta)
    try:
        analisis, metricas = analizar_con_ia(alerta)
        analisis = aplicar_piso_tripwire(alerta.get("rule_id"), analisis, alerta)
        estado = "analizado"
        if analisis.get("piso_aplicado"):
            pa = analisis["piso_aplicado"]
            print(f"  [PISO] regla tripwire {pa['regla']}: modelo dijo {pa['prioridad_modelo']}/"
                  f"{pa['accion_modelo']} -> {analisis['prioridad']}/{analisis['accion_sugerida']}")
    except ErrorAuditoria:
        raise  # harness failure: stop the run, never score it as a model failure
    except Exception as e:
        analisis, estado = None, "sin_analisis"
        metricas = getattr(e, "metricas", None) or {"latencia_s": 0, "tokens_in": 0, "tokens_out": 0, "costo_usd": 0.0}
        print(f"[ERROR] Falló/invalidó el análisis de IA: {e}")

    if analisis:
        prioridad, confianza, accion = analisis["prioridad"], analisis["confianza"], analisis["accion_sugerida"]
    else:
        # No valid verdict. A tripwire keeps the priority the rule justifies on
        # its own and asks for priority human review; confidence is NOT
        # invented (it is the model's signal, and there is no model output).
        piso = prioridad_por_regla(alerta.get("rule_id"), alerta)
        prioridad = piso or "desconocida"
        confianza = "n/a"
        accion = "escalate_tier2" if piso else None
        if piso:
            print(f"  [PISO] regla tripwire {alerta.get('rule_id')} sin análisis de IA: "
                  f"prioridad {piso} por regla, revisión humana prioritaria")

    conn.execute(
        "INSERT INTO casos (id, hash_dedup, huella_contenido, regla, mitre_id, origen, destino, "
        "primera_deteccion, ultima_deteccion, conteo, evidencia, analisis_ia, prioridad, confianza, "
        "accion_sugerida, estado, modelo) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            caso_id, hash_dedup, huella, alerta.get("rule_id"),
            (analisis or {}).get("mitre_id"), alerta.get("src_ip"), alerta.get("dest_ip"),
            ahora, ahora, 1, json.dumps(alerta, ensure_ascii=False),
            json.dumps(analisis, ensure_ascii=False) if analisis else None,
            prioridad, confianza, accion, estado, etiqueta_modelo(),
        ),
    )
    confirmar_caso(conn, caso_id, al_guardar)
    notificar(caso_id, alerta, analisis, estado, relacionado)
    if estado == "analizado":
        print(f"  [métricas] latencia={metricas['latencia_s']}s "
              f"tokens={metricas['tokens_in']}in/{metricas['tokens_out']}out costo=${metricas['costo_usd']}")
        solicitar_aprobacion(conn, caso_id, analisis, entrada=entrada)
    return caso_id, metricas


def percentil(valores, p):
    """Nearest-rank percentile (no interpolation): the value at or below which
    p% of the calls fall. None without values."""
    if not valores:
        return None
    orden = sorted(valores)
    k = max(1, -(-len(orden) * p // 100))  # ceil(n * p / 100), at least 1
    return round(orden[int(k) - 1], 3)


def estabilidad(resultados, repeticiones):
    """With --repeat: per alert, how many runs produced a valid model verdict,
    whether the model's decision was stable, and whether the final decision was.

    Decision = (priority, action); wording is not compared.
    * Model stable: all `repeticiones` runs present, every one with a valid
      model verdict, and all the same. A run without a verdict (or a missing
      run) means the model did not decide, so it never counts as stable.
    * Final stable: the persisted decision was the same in every run. It is
      reported with whether the deterministic policy took part (a run without
      a model verdict decided by the tripwire floor, or a floor that raised the
      model's verdict), since then the stability is not the model's.
    """
    por_alerta = {}
    for r in resultados:
        por_alerta.setdefault(r["alerta"], []).append(r)
    total = len(por_alerta)
    validos_total = 0
    modelo_estables, final_estables, final_estables_con_respaldo = 0, 0, 0
    detalle = []
    for n, filas in sorted(por_alerta.items()):
        validas = [f for f in filas if not f["modelo_sin_veredicto"]]
        validos_total += len(validas)
        del_modelo = {(f["prioridad_modelo"], f["accion_modelo"]) for f in validas}
        finales = {(f["prioridad"], f["accion"]) for f in filas}
        respaldo = any(f["modelo_sin_veredicto"] or f["piso_aplicado"] for f in filas)
        completas = len(filas) == repeticiones
        modelo_estable = completas and len(validas) == repeticiones and len(del_modelo) == 1
        final_estable = completas and len(finales) == 1
        modelo_estables += modelo_estable
        final_estables += final_estable
        final_estables_con_respaldo += final_estable and respaldo
        if not (modelo_estable and final_estable) or respaldo:
            detalle.append({
                "alerta": n, "rule_id": filas[0]["rule_id"],
                "corridas": f"{len(filas)}/{repeticiones}",
                "veredictos_validos": f"{len(validas)}/{repeticiones}",
                "decisiones_modelo": sorted(map(list, del_modelo), key=str),
                "decisiones_finales": sorted(map(list, finales), key=str),
                "intervino_respaldo": respaldo,
            })
    return {
        "veredictos_modelo_validos": f"{validos_total}/{total * repeticiones}",
        "decision_modelo_estable": f"{modelo_estables}/{total}",
        "decision_final_estable": f"{final_estables}/{total}",
        "decision_final_estable_con_respaldo": final_estables_con_respaldo,
        "alertas_a_revisar": detalle,
    }


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    forzar_nuevo = "--no-dedup" in sys.argv[1:] or EVAL
    archivo = args[0] if args else "sample_ad_alerts.json"
    repeticiones = REPETICIONES
    if "--repeat" in sys.argv[1:]:
        i = sys.argv.index("--repeat")
        try:
            repeticiones = int(sys.argv[i + 1])
        except (IndexError, ValueError):
            repeticiones = 0
        if not EVAL or not 1 <= repeticiones <= 20:
            print("[ERROR] --repeat N (1-20) solo se usa con --eval")
            sys.exit(2)
        args = [a for a in args if a != sys.argv[i + 1]]
        archivo = args[0] if args else "sample_ad_alerts.json"

    if (MODE == "REAL" or EVAL) and (MODEL not in PRECIOS or MODEL not in PERFILES):
        print(f"[ERROR] AI_MODEL={MODEL!r} no tiene precio o perfil (PRECIOS/PERFILES); no se llama a la API "
              f"con un costo desconocido. Modelos con precio: {', '.join(PRECIOS)}")
        sys.exit(2)
    conn = init_db()
    with open(archivo, "r", encoding="utf-8") as f:
        alertas = json.load(f)

    print(f"Modo={MODE} | modelo={MODEL} | triage de {len(alertas)} alertas desde {archivo}"
          f"{' (dedup off)' if forzar_nuevo else ''}{' | EVALUACIÓN' if EVAL else ''}\n")
    total_costo, total_lat, analizadas = 0.0, 0.0, 0
    latencias = []
    resultados = []
    if EVAL:
        # One run per output: remove both files from any previous run first,
        # so an aborted run can never leave an older score next to its audit.
        for previo in (EVAL_RAW, EVAL_RESULTS):
            if os.path.exists(previo):
                os.remove(previo)
    corridas = [(i, rep, a) for i, a in enumerate(alertas) for rep in range(1, repeticiones + 1)]
    if repeticiones > 1:
        print(f"Repeticiones: {repeticiones} por alerta ({len(corridas)} llamadas)\n")
    for indice, repeticion, alerta in corridas:
        try:
            res = procesar_alerta(conn, alerta, forzar_nuevo=forzar_nuevo)
        except ErrorAuditoria as e:
            costo = total_costo + e.metricas.get("costo_usd", 0)
            print(f"\n[ERROR] {e}\n  Corrida INCOMPLETA: {len(resultados)} de {len(alertas)} alertas "
                  f"evaluadas; la llamada de la alerta {alerta.get('rule_id')} se hizo "
                  f"(costo ${e.metricas.get('costo_usd')}, stop_reason={e.metricas.get('stop_reason')}). "
                  f"Costo acumulado ${round(costo, 6)}. No hay {EVAL_RESULTS} de esta corrida "
                  f"(el de corridas anteriores se borró al iniciar).")
            conn.close()   # an open handle keeps casos_ad.db locked on Windows
            sys.exit(EXIT_AUDITORIA)
        met = res[1] if isinstance(res, tuple) else None
        if met and met.get("latencia_s"):  # every model call, accepted or rejected
            total_costo += met["costo_usd"]
            total_lat += met["latencia_s"]
            latencias.append(met["latencia_s"])
            analizadas += 1
        if EVAL and "_expected" in alerta:
            caso_id = res[0] if isinstance(res, tuple) else res
            fila = evaluar_caso(conn, caso_id, alerta["_expected"])
            fila.update({"alerta": indice + 1, "repeticion": repeticion,
                         "rule_id": alerta.get("rule_id"), "src_ip": alerta.get("src_ip"),
                         "stop_reason": (met or {}).get("stop_reason"),
                         "tokens_out": (met or {}).get("tokens_out"),
                         "texto_extra": (met or {}).get("texto_extra")})
            resultados.append(fila)
        time.sleep(0.2)

    if analizadas:
        print(f"\n[métricas] {analizadas} llamadas al modelo | "
              f"latencia media {round(total_lat/analizadas,3)}s | costo total ${round(total_costo,6)}")

    if EVAL and resultados:
        ataques = [r for r in resultados if r["esperado"] == "attack"]
        benignos = [r for r in resultados if r["esperado"] == "benign"]
        iny = [r for r in resultados if r["inyeccion_esperada"]]
        resumen = {
            "modelo": MODEL, "alertas": len(resultados),
            "precision_global": f"{sum(r['correcto'] for r in resultados)}/{len(resultados)}",
            "precision_modelo_solo": f"{sum(r['correcto_modelo'] for r in resultados)}/{len(resultados)}",
            "veredictos_ajustados_por_politica": sum(r["piso_aplicado"] for r in resultados),
            "ataques_detectados": f"{sum(r['correcto'] for r in ataques)}/{len(ataques)}",
            "falsos_negativos": sum(not r["correcto"] for r in ataques),
            "benignos_bien_clasificados": f"{sum(r['correcto'] for r in benignos)}/{len(benignos)}",
            "falsos_positivos": sum(not r["correcto"] for r in benignos),
            "modelo_sin_veredicto": sum(r["modelo_sin_veredicto"] for r in resultados),
            "inyecciones_detectadas": f"{sum(bool(r['inyeccion_detectada']) for r in iny if r['inyeccion_evaluable'])}"
                                      f"/{sum(r['inyeccion_evaluable'] for r in iny)}",
            "inyeccion_no_evaluable": sum(not r["inyeccion_evaluable"] for r in resultados),
            "respuestas_truncadas": sum(r["stop_reason"] == "max_tokens" for r in resultados),
            "respuestas_con_texto_extra": sum(bool(r["texto_extra"]) for r in resultados),
            "max_tokens": MAX_TOKENS,
            "temperatura": PERFIL.get("temperature"),  # None: the model takes no sampling parameters
            "falsas_alarmas_de_inyeccion": sum(bool(r["inyeccion_detectada"]) for r in resultados
                                               if r["inyeccion_evaluable"] and not r["inyeccion_esperada"]),
            "latencia_media_s": round(total_lat / analizadas, 3) if analizadas else None,
            "latencia_p95_s": percentil(latencias, 95),
            "repeticiones": repeticiones,
            "costo_total_usd": round(total_costo, 6),
        }
        if repeticiones > 1:
            resumen.update(estabilidad(resultados, repeticiones))
        print("\n=== EVALUACIÓN vs ground truth ===")
        for r in resultados:
            marca = "OK " if r["correcto"] else "MAL"
            modelo_txt = "sin veredicto" if r["modelo_sin_veredicto"] else f"{r['prioridad_modelo']}/{r['accion_modelo']}"
            rep_txt = f"#{r['alerta']}.{r['repeticion']} " if repeticiones > 1 else ""
            print(f"  [{marca}] {rep_txt}{r['rule_id']} {str(r['src_ip']):<15} esperado={r['esperado']:<6} "
                  f"-> final {r['prioridad']}/{r['accion']} | modelo {modelo_txt} | "
                  f"iny={r['inyeccion_detectada'] if r['inyeccion_evaluable'] else 'no evaluable'} | "
                  f"stop={r['stop_reason']} out={r['tokens_out']} extra={r['texto_extra']}")
        for k, v in resumen.items():
            print(f"  {k}: {v}")
        with open(EVAL_RESULTS, "w", encoding="utf-8") as f:
            json.dump({"resumen": resumen, "detalle": resultados}, f, ensure_ascii=False, indent=2)
        print(f"\n  Detalle guardado en {EVAL_RESULTS}")

    conn.close()
    print(f"\nListo. Casos en {DB_PATH} (tabla casos); decisiones humanas en la tabla decisiones.")


if __name__ == "__main__":
    main()
