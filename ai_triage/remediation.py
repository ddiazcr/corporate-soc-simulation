"""
AI-assisted playbook selection and template-generated remediation scripts for
human review. Nothing here runs a script, a process or a command.

Flow, for one case the analyst approved at the gate:
  1. Approval at the gate (`a`) authorises only this step: generating a
     PROPOSAL. It does not approve the proposal's content or its execution.
  2. The model picks playbook IDs from a fixed catalogue, or abstains. It never
     writes code and never chooses an identity.
  3. Identities come from the alert by deterministic extraction, bound to the
     role each playbook needs (R3: the member that was added and the group it
     was added to; never the subject who made the change). A value that is
     missing, ambiguous, in the wrong format or protected makes the playbook
     abstain, with the reason recorded.
  4. A script is rendered from a versioned template: preview (-WhatIf) unless
     the analyst passes -Apply, domain and identity checks (SID) and current
     state checks before any change, no password in the file.
  5. Every attempt is recorded in `remediaciones` (model asked, raw proposal,
     validation, reason for any rejection, catalogue and template versions,
     path and SHA-256). Retries never overwrite earlier files or rows.

Usage (from ai_triage/):
    python remediation.py --caso <case id>
    python remediation.py --aprobados      # every approved case without a proposal
AI_MODE / AI_MODEL as in soc_ai_triage.py; in SIMULADO mode the deterministic
baseline stands in for the model (no API call).
"""
import hashlib
import json
import os
import re
import sys
import time
from datetime import datetime, timezone

import soc_ai_triage as t

CATALOGO_VERSION = "1"
DIR_SALIDA = os.environ.get("REMEDIATION_DIR", "remediation_out")

# Lab facts the templates check at run time (and the generator before it).
DOMINIO_DNS = "lab.local"
DOMINIO_SID = "S-1-5-21-153885558-3855985122-1781076326"
RID_PROTEGIDOS = {"500": "built-in Administrator", "502": "krbtgt"}
CUENTAS_SENUELO = {"svc_sql_backup", "adm_backup_legacy"}  # honeytoken and decoy
SIDS_SENUELO = {f"{DOMINIO_SID}-1114"}  # svc_sql_backup (Service ID in its 4769 events)
# adm_backup_legacy: objectGUID verified on DC01 on 2026-11-18
# (docs/evidence/offline-kerberoast-2026-11-15/ad-object-resolution.txt); same
# value as soc_ai_triage.DECOY_OBJECT_GUID. Its SID was not recorded, so the
# templates check the GUID and the names when they resolve the account.
GUID_SENUELO = t.DECOY_OBJECT_GUID
GRUPOS_PRIVILEGIADOS = {  # group SID -> name; R3 only acts on these
    f"{DOMINIO_SID}-512": "Domain Admins",
    f"{DOMINIO_SID}-518": "Schema Admins",
    f"{DOMINIO_SID}-519": "Enterprise Admins",
    "S-1-5-32-544": "Administrators",
}

CATALOGO = {
    "R1": {"titulo": "Reset the account's password and require a change at next logon",
           "eventos": {"4769"}, "plantilla": "R1", "plantilla_version": "1"},
    "R2": {"titulo": "Disable the account",
           "eventos": {"4769"}, "plantilla": "R2", "plantilla_version": "1"},
    "R3": {"titulo": "Remove the added member from the privileged group",
           "eventos": {"4728", "4732", "4756"}, "plantilla": "R3", "plantilla_version": "1"},
}
# R4 (export the related Security events) is deferred: an export needs a time
# window verified on DC01, and the alert carries only the manager's timestamp,
# which has been days off. See README.

# Deterministic baseline: what a fixed rule -> playbook map proposes. Used in
# SIMULADO mode and recorded next to every model proposal for comparison.
LINEA_BASE = {"100212": ["R1"], "100220": ["R3"]}

SCHEMA_PROPUESTA = {
    "type": "object",
    "properties": {
        "sin_propuesta": {"type": "boolean"},
        "playbooks": {"type": "array", "items": {"type": "string", "enum": sorted(CATALOGO)}},
        "razon": {"type": "string"},
    },
    "required": ["sin_propuesta", "playbooks", "razon"],
    "additionalProperties": False,
}

_RE_SID = re.compile(r"^S-1-5-21-\d{1,10}-\d{1,10}-\d{1,10}-\d{1,10}$|^S-1-5-32-\d{1,4}$")
_RE_UPN = re.compile(r"^[A-Za-z0-9._-]{1,20}@LAB\.LOCAL$", re.IGNORECASE)
_RE_CASO = re.compile(r"^[0-9a-f]{16}-[0-9a-f]{8}$")


class Rechazo(Exception):
    """A playbook (or the whole proposal) cannot be generated safely."""


# --------------------------------------------------------------------------- #
# Identity extraction (deterministic, role-bound)
# --------------------------------------------------------------------------- #
def _unico(patron, texto, que):
    """Exactly one match of a labelled value, or refuse: a second label inside
    an attacker-chosen name must not be able to redirect the playbook."""
    hallados = re.findall(patron, texto or "")
    if len(hallados) != 1:
        raise Rechazo(f"{que}: {len(hallados)} matches in raw_log, need exactly 1")
    return hallados[0]


def identidad_miembro_y_grupo(alerta):
    """R3: the member added and the group, from the 4728/4732/4756 message.
    Only SIDs are used; the member's display name is never mapped to an account."""
    raw = alerta.get("raw_log") or ""
    miembro = _unico(r"Member: Security ID: (S-1-[0-9-]+)", raw, "member SID")
    grupo = _unico(r"Group: Security ID: (S-1-[0-9-]+)", raw, "group SID")
    for sid, que in ((miembro, "member"), (grupo, "group")):
        if not _RE_SID.match(sid):
            raise Rechazo(f"{que} SID {sid!r} has an unexpected format")
    if not miembro.startswith(DOMINIO_SID + "-"):
        raise Rechazo(f"member SID {miembro} is not in domain {DOMINIO_SID}")
    rid = miembro.rsplit("-", 1)[1]
    if rid in RID_PROTEGIDOS:
        raise Rechazo(f"member is the {RID_PROTEGIDOS[rid]} (RID {rid}): protected")
    if miembro in SIDS_SENUELO:
        raise Rechazo("member is a decoy account: protected")
    # The member's name in the event is attacker-influenced text, so it can only
    # make the proposal more cautious, never select an account: a protected
    # name refuses here, and the template checks the resolved account again.
    nombre = _unico(r"Member: Security ID: S-1-[0-9-]+ Account Name: CN=([^,]+),", raw, "member name").strip().lower()
    if nombre in CUENTAS_SENUELO:
        raise Rechazo("member is a decoy account: protected")
    if nombre.startswith("svc_") or nombre in {"administrator", "krbtgt"} or nombre.endswith("$"):
        raise Rechazo(f"member {nombre!r} is protected or looks like a service account")
    if grupo not in GRUPOS_PRIVILEGIADOS:
        raise Rechazo(f"group SID {grupo} is not in the privileged-group allowlist")
    return {"member_sid": miembro, "group_sid": grupo, "group_name": GRUPOS_PRIVILEGIADOS[grupo]}


def identidad_solicitante(alerta):
    """R1/R2: the account that requested the ticket in a 4769, as a UPN in the
    lab domain. A display name or any other format is refused, not mapped."""
    upn = (alerta.get("target_user") or "").strip()
    if not _RE_UPN.match(upn):
        raise Rechazo(f"requesting account {upn!r} is not a UPN in {DOMINIO_DNS.upper()} with a plain name")
    cuenta = upn.split("@", 1)[0].lower()
    if cuenta in CUENTAS_SENUELO:
        raise Rechazo("requesting account is a decoy account: protected")
    if cuenta in {"administrator", "krbtgt"} or cuenta.endswith("$"):
        raise Rechazo(f"requesting account {cuenta!r} is protected")
    if cuenta.startswith("svc_"):
        raise Rechazo("account looks like a service account: needs a service-specific procedure, "
                      "not a generic reset or disable")
    raw = alerta.get("raw_log") or ""
    en_raw = _unico(r"Account Information: Account Name: (\S+)", raw, "requesting account")
    if en_raw.lower() != upn.lower():
        raise Rechazo("target_user does not match the account named in raw_log")
    return {"upn": upn}


EXTRACTORES = {"R1": identidad_solicitante, "R2": identidad_solicitante, "R3": identidad_miembro_y_grupo}


# --------------------------------------------------------------------------- #
# Templates
# --------------------------------------------------------------------------- #
def _ps(valor):
    """A value for a PowerShell single-quoted string. Every value reaching a
    template was already validated against a strict pattern; this refuses
    anything that would need escaping, as a second barrier."""
    if not re.fullmatch(r"[A-Za-z0-9@._-]+", valor):
        raise Rechazo(f"value {valor!r} is not safe to place in a script")
    return f"'{valor}'"


_CABECERA = """<#
NIMBREK SOC - remediation PROPOSAL for human review. The pipeline never runs it.
Case:          {caso}
Playbook:      {pb} - {titulo}
Alert:         rule {regla}, event {evento}, manager timestamp {ts} (manager clock, may be skewed)
Generated:     {momento} | catalogue v{cat} | template {pb} v{tv} | model {modelo} | attempt {intento}
Approval at the gate authorised generating this proposal only. Review every line.
Without -Apply every change runs as a preview (-WhatIf). Run on a domain controller,
as a domain admin, with the ActiveDirectory module.
#>
[CmdletBinding()]
param([switch]$Apply{param_extra})
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$d = Get-ADDomain
if ($d.DNSRoot -ne {dominio} -or $d.DomainSID.Value -ne {dominio_sid}) {{
    throw "Wrong domain: $($d.DNSRoot) $($d.DomainSID.Value)"
}}
"""

_CHEQUEO_PROTEGIDA = """function Assert-NotProtected($acct) {{
    $rid = $acct.SID.Value.Split('-')[-1]
    if ($rid -in @('500','502') -or $acct.SamAccountName -like '*$' -or $acct.SamAccountName -like 'svc_*' -or
        $acct.SamAccountName -in @('svc_sql_backup','adm_backup_legacy') -or
        $acct.ObjectGUID.Guid -eq {guid_senuelo}) {{
        throw "Protected account $($acct.SamAccountName): not handled by this playbook"
    }}
}}
"""

_CUENTA_POR_UPN = """$upn = {upn}
$u = @(Get-ADUser -Filter "UserPrincipalName -eq '$upn'" -Properties Enabled, PasswordLastSet)
if ($u.Count -ne 1) {{ throw "Expected exactly one account with UPN $upn, found $($u.Count)" }}
$u = $u[0]
"Account: $($u.SamAccountName)  SID: $($u.SID.Value)  Enabled: $($u.Enabled)  PasswordLastSet: $($u.PasswordLastSet)"
if ($u.SID.Value -ne $ConfirmSid) {{ throw "SID $($u.SID.Value) is not the -ConfirmSid given: verify the account first" }}
Assert-NotProtected $u
"""

PLANTILLAS = {
    "R1": _CUENTA_POR_UPN + """if ($Apply) {{
    $pw = Read-Host -AsSecureString "New password for $($u.SamAccountName)"
}} else {{
    $pw = New-Object System.Security.SecureString   # preview only; no password is stored anywhere
}}
Set-ADAccountPassword -Identity $u.SID -Reset -NewPassword $pw -WhatIf:(-not $Apply)
Set-ADUser -Identity $u.SID -ChangePasswordAtLogon $true -WhatIf:(-not $Apply)
""",
    "R2": _CUENTA_POR_UPN + """if (-not $u.Enabled) {{ "Already disabled: nothing to do"; return }}
Disable-ADAccount -Identity $u.SID -WhatIf:(-not $Apply)
""",
    "R3": """$groupSid = {group_sid}
$memberSid = {member_sid}
$g = Get-ADGroup -Identity $groupSid
$m = Get-ADUser -Identity $memberSid
"Group: $($g.Name) ($($g.SID.Value))  Member: $($m.SamAccountName) ($($m.SID.Value))"
if ($g.SID.Value -ne $groupSid -or $m.SID.Value -ne $memberSid) {{ throw "Identity mismatch" }}
Assert-NotProtected $m
$now = @(Get-ADGroupMember -Identity $g.SID | Where-Object {{ $_.SID.Value -eq $memberSid }})
if ($now.Count -eq 0) {{ "Not a member of $($g.Name) now: nothing to do"; return }}
Remove-ADGroupMember -Identity $g.SID -Members $m.SID -Confirm:$false -WhatIf:(-not $Apply)
""",
}
PARAM_EXTRA = {"R1": ",\n      [Parameter(Mandatory)][string]$ConfirmSid",
               "R2": ",\n      [Parameter(Mandatory)][string]$ConfirmSid", "R3": ""}


_META = {  # what each header value may look like; anything else is not printed
    "caso": r"[0-9a-f]{16}-[0-9a-f]{8}",
    "regla": r"\d{1,6}",
    "evento": r"\d{1,5}",
    "ts": r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?([+-]\d{2}:?\d{2}|Z)",
    "momento": r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?([+-]\d{2}:?\d{2}|Z)",
    "modelo": r"[a-z0-9.-]{1,60}",
    "intento": r"\d{1,6}",
}
OMITIDO = "[omitted: unexpected format]"


def _meta(clave, valor):
    """Header values are data from the alert and the run. A value that does not
    match its strict pattern is replaced, so it can never close the comment
    block or add a line of code."""
    texto = str(valor) if valor is not None else ""
    return texto if re.fullmatch(_META[clave], texto) else OMITIDO


def renderizar(pb, identidad, caso_id, alerta, modelo, intento, momento):
    meta = CATALOGO[pb]
    cabecera = _CABECERA.format(
        caso=_meta("caso", caso_id), pb=pb, titulo=meta["titulo"], regla=_meta("regla", alerta.get("rule_id")),
        evento=_meta("evento", alerta.get("event_id")), ts=_meta("ts", alerta.get("timestamp")),
        momento=_meta("momento", momento), cat=CATALOGO_VERSION, tv=meta["plantilla_version"],
        modelo=_meta("modelo", modelo), intento=_meta("intento", intento),
        param_extra=PARAM_EXTRA[pb], dominio=_ps(DOMINIO_DNS), dominio_sid=_ps(DOMINIO_SID),
    )
    valores = {k: _ps(v) for k, v in identidad.items() if k != "group_name"}
    script = (cabecera + _CHEQUEO_PROTEGIDA.format(guid_senuelo=_ps(GUID_SENUELO))
              + PLANTILLAS[meta["plantilla"]].format(**valores))
    # Structural check: one comment block, opened on line 1 and closed once.
    if script.count("<#") != 1 or script.count("#>") != 1 or not script.startswith("<#"):
        raise Rechazo("rendered script does not have exactly one header comment block")
    return script


# --------------------------------------------------------------------------- #
# Model call (selection only)
# --------------------------------------------------------------------------- #
def cargar_prompt():
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "remediation_prompt.txt"),
              encoding="utf-8") as f:
        return f.read()


def validar_propuesta(p):
    if not isinstance(p, dict) or set(p) != {"sin_propuesta", "playbooks", "razon"}:
        raise Rechazo("proposal does not match the schema")
    if not isinstance(p["sin_propuesta"], bool) or not isinstance(p["playbooks"], list):
        raise Rechazo("proposal has wrong types")
    if any(pb not in CATALOGO for pb in p["playbooks"]) or len(set(p["playbooks"])) != len(p["playbooks"]):
        raise Rechazo("proposal names an unknown or repeated playbook")
    if p["sin_propuesta"] == bool(p["playbooks"]):
        raise Rechazo("proposal must either abstain or name playbooks, not both or neither")
    return p


def pedir_seleccion(alerta, analisis):
    """Ask the model which playbooks apply. Returns (raw text, proposal, metrics);
    metrics: cost in USD, input/output tokens, latency of the call in seconds."""
    if t.MODE != "REAL":
        pbs = LINEA_BASE.get(str(alerta.get("rule_id")), [])
        p = {"sin_propuesta": not pbs, "playbooks": pbs, "razon": "[SIMULADO] deterministic baseline"}
        return json.dumps(p), p, {"costo_usd": 0.0, "tokens_in": 0, "tokens_out": 0, "latencia_s": 0.0}
    import requests
    datos = {"alert": alerta, "triage_verdict": {k: analisis.get(k) for k in
             ("resumen", "prioridad", "accion_sugerida", "mitre_id")} if analisis else None}
    cuerpo = {
        "model": t.MODEL,
        "max_tokens": t.MAX_TOKENS,
        "system": cargar_prompt(),
        "messages": [{"role": "user", "content": "<case>\n" + json.dumps(datos, ensure_ascii=False) + "\n</case>"}],
        "output_config": {"format": {"type": "json_schema", "schema": SCHEMA_PROPUESTA}},
    }
    if "temperature" in t.PERFIL:
        cuerpo["temperature"] = t.PERFIL["temperature"]
    inicio = time.monotonic()
    r = requests.post("https://api.anthropic.com/v1/messages", timeout=60, json=cuerpo,
                      headers={"x-api-key": os.environ["ANTHROPIC_API_KEY"],
                               "anthropic-version": "2023-06-01", "content-type": "application/json"})
    r.raise_for_status()
    data = r.json()
    latencia = round(time.monotonic() - inicio, 3)
    texto = "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")
    u = data.get("usage", {})
    ti, to = u.get("input_tokens", 0), u.get("output_tokens", 0)
    cr, cw = u.get("cache_read_input_tokens", 0) or 0, u.get("cache_creation_input_tokens", 0) or 0
    p_in, p_out, m_lect, m_escr = t.precios_de(t.MODEL, ti + cr + cw)  # per-token prices
    costo = round(ti * p_in + to * p_out + cr * p_in * m_lect + cw * p_in * m_escr, 6)
    metricas = {"costo_usd": costo, "tokens_in": ti, "tokens_out": to, "latencia_s": latencia}
    if data.get("stop_reason") != "end_turn":
        e = Rechazo(f"model stop_reason={data.get('stop_reason')!r}")
        e.metricas = metricas  # a paid call that produced nothing usable is still recorded
        raise e
    try:
        propuesta = json.loads(texto)
    except ValueError as e:
        err = Rechazo(f"model output is not JSON: {e}")
        err.metricas = metricas
        raise err
    return texto, propuesta, metricas


# --------------------------------------------------------------------------- #
# Records and files
# --------------------------------------------------------------------------- #
def init_tabla(conn):
    conn.execute("""
        CREATE TABLE IF NOT EXISTS remediaciones (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            caso_id TEXT, intento INTEGER, momento TEXT,
            modelo_solicitado TEXT, catalogo_version TEXT, plantilla_version TEXT,
            propuesta_original TEXT, linea_base TEXT, validacion TEXT,
            playbook TEXT, parametros TEXT,
            estado TEXT,     -- proposed | abstained | rejected | error
            motivo TEXT, ruta TEXT, sha256 TEXT,
            costo_usd REAL, tokens_in INTEGER, tokens_out INTEGER, latencia_s REAL
        )
    """)
    # Tables created before the metric columns get them; earlier rows stay NULL.
    existentes = {f[1] for f in conn.execute("PRAGMA table_info(remediaciones)")}
    for col, tipo in (("costo_usd", "REAL"), ("tokens_in", "INTEGER"), ("tokens_out", "INTEGER"),
                      ("latencia_s", "REAL")):
        if col not in existentes:
            conn.execute(f"ALTER TABLE remediaciones ADD COLUMN {col} {tipo}")
    conn.commit()


def ruta_segura(caso_id, intento, pb):
    if not _RE_CASO.match(caso_id or ""):
        raise Rechazo(f"case id {caso_id!r} has an unexpected format")
    base = os.path.realpath(DIR_SALIDA)
    ruta = os.path.realpath(os.path.join(base, f"{caso_id}-a{intento}-{pb}.ps1"))
    if os.path.dirname(ruta) != base:
        raise Rechazo("output path escapes the remediation directory")
    return ruta


def escribir(ruta, texto):
    """New file only ('x'): an earlier attempt is never overwritten."""
    os.makedirs(os.path.dirname(ruta), exist_ok=True)
    datos = texto.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
    with open(ruta, "xb") as f:
        f.write(datos)
    return hashlib.sha256(datos).hexdigest()


def _fila(conn, **c):
    # The call's metrics go on every row of the attempt (one call per attempt).
    m = c.get("metricas") or {}
    conn.execute(
        "INSERT INTO remediaciones (caso_id, intento, momento, modelo_solicitado, catalogo_version, "
        "plantilla_version, propuesta_original, linea_base, validacion, playbook, parametros, estado, motivo, "
        "ruta, sha256, costo_usd, tokens_in, tokens_out, latencia_s) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (c["caso_id"], c["intento"], c["momento"], c["modelo"], CATALOGO_VERSION, c.get("plantilla_version"),
         c.get("propuesta"), c.get("linea_base"), c.get("validacion"), c.get("playbook"),
         c.get("parametros"), c["estado"], c.get("motivo"), c.get("ruta"), c.get("sha256"),
         m.get("costo_usd"), m.get("tokens_in"), m.get("tokens_out"), m.get("latencia_s")))


# --------------------------------------------------------------------------- #
# One case
# --------------------------------------------------------------------------- #
def ultima_decision(conn, caso_id):
    fila = conn.execute("SELECT decision FROM decisiones WHERE caso_id=? ORDER BY id DESC LIMIT 1",
                        (caso_id,)).fetchone()
    return fila[0] if fila else None


def proponer(conn, caso_id):
    """Generate the proposal for one approved case. Returns the rows written."""
    init_tabla(conn)
    if ultima_decision(conn, caso_id) != "approved":
        raise Rechazo(f"case {caso_id} is not approved at the gate: no proposal is generated")
    fila = conn.execute("SELECT evidencia, analisis_ia FROM casos WHERE id=?", (caso_id,)).fetchone()
    if not fila:
        raise Rechazo(f"case {caso_id} not found")
    alerta = json.loads(fila[0])
    analisis = json.loads(fila[1]) if fila[1] else None
    intento = 1 + conn.execute("SELECT COALESCE(MAX(intento), 0) FROM remediaciones WHERE caso_id=?",
                               (caso_id,)).fetchone()[0]
    momento = datetime.now(timezone.utc).isoformat()
    modelo = t.MODEL if t.MODE == "REAL" else "simulado"
    base = {"caso_id": caso_id, "intento": intento, "momento": momento, "modelo": modelo,
            "linea_base": json.dumps(LINEA_BASE.get(str(alerta.get("rule_id")), []))}
    filas = []

    try:
        texto, propuesta, metricas = pedir_seleccion(alerta, analisis)
    except Exception as e:  # API, parse or stop_reason failure: recorded, nothing generated
        _fila(conn, **base, estado="error", motivo=f"model call failed: {e}",
              metricas=getattr(e, "metricas", None))
        conn.commit()
        return [("error", None, str(e))]
    base["propuesta"] = texto
    base["metricas"] = metricas
    try:
        validar_propuesta(propuesta)
    except Rechazo as e:
        _fila(conn, **base, estado="rejected", motivo=str(e), validacion="schema")
        conn.commit()
        return [("rejected", None, str(e))]

    if propuesta["sin_propuesta"]:
        _fila(conn, **base, estado="abstained", motivo=f"model: {propuesta['razon']}")
        conn.commit()
        return [("abstained", None, propuesta["razon"])]

    for pb in propuesta["playbooks"]:
        meta = CATALOGO[pb]
        try:
            if str(alerta.get("event_id")) not in meta["eventos"]:
                raise Rechazo(f"{pb} does not apply to event {alerta.get('event_id')}")
            identidad = EXTRACTORES[pb](alerta)
            script = renderizar(pb, identidad, caso_id, alerta, modelo, intento, momento)
            ruta = ruta_segura(caso_id, intento, pb)
        except Rechazo as e:
            _fila(conn, **base, playbook=pb, plantilla_version=meta["plantilla_version"],
                  estado="rejected", motivo=str(e), validacion="identity/applicability")
            conn.commit()
            filas.append(("rejected", pb, str(e)))
            continue
        try:
            sha = escribir(ruta, script)
        except OSError as e:  # includes FileExistsError: recorded, earlier artifacts kept, retry allowed
            _fila(conn, **base, playbook=pb, plantilla_version=meta["plantilla_version"],
                  parametros=json.dumps(identidad), estado="error", motivo=f"write failed: {e}",
                  validacion="ok", ruta=ruta)
            conn.commit()
            filas.append(("error", pb, str(e)))
            continue
        # Each artifact's row is committed right after its file, so a later
        # failure cannot leave a written file without its record.
        _fila(conn, **base, playbook=pb, plantilla_version=meta["plantilla_version"],
              parametros=json.dumps(identidad), estado="proposed", validacion="ok", ruta=ruta, sha256=sha)
        conn.commit()
        filas.append(("proposed", pb, ruta))
    return filas


def main():
    args = sys.argv[1:]
    conn = t.init_db()
    init_tabla(conn)
    if "--caso" in args:
        casos = [args[args.index("--caso") + 1]]
    elif "--aprobados" in args:
        casos = [r[0] for r in conn.execute(
            "SELECT c.id FROM casos c WHERE (SELECT d.decision FROM decisiones d WHERE d.caso_id=c.id "
            "ORDER BY d.id DESC LIMIT 1)='approved' AND NOT EXISTS (SELECT 1 FROM remediaciones r "
            "WHERE r.caso_id=c.id)")]
    else:
        print(__doc__)
        return 2
    print(f"Modo={t.MODE} | modelo={t.MODEL if t.MODE == 'REAL' else 'simulado'} | catálogo v{CATALOGO_VERSION}"
          " | propuestas para revisión humana: nada se ejecuta")
    for caso_id in casos:
        try:
            filas = proponer(conn, caso_id)
        except Rechazo as e:
            print(f"  {caso_id}: sin propuesta ({e})")
            continue
        for estado, pb, detalle in filas:
            print(f"  {caso_id}: {pb or '-'} {estado}: {detalle}")
        m = conn.execute("SELECT costo_usd, tokens_in, tokens_out, latencia_s FROM remediaciones "
                         "WHERE caso_id=? ORDER BY id DESC LIMIT 1", (caso_id,)).fetchone()
        if m and m[0] is not None:
            print(f"  [métricas selección] latencia={m[3]}s tokens={m[1]}in/{m[2]}out costo=${m[0]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
