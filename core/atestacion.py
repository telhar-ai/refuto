# -*- coding: utf-8 -*-
"""Puerto de evidencia: un checkpoint del diario como in-toto Statement v1 en un sobre DSSE.

ADR-0025. Lo que sale de refuto hacia CUALQUIER sistema de evidencia —el del producto, un log
de transparencia, un auditor— no es el diario: es su cabeza y su tamaño, en el sobre que el
ecosistema de atestaciones ya sabe leer.

    PAE(tipo, cuerpo) = "DSSEv1" SP len(tipo) SP tipo SP len(cuerpo) SP cuerpo
                       (especificación DSSE, `envelope.md`; las longitudes en bytes, en ASCII)

Qué compra y qué no
-------------------
Un tercero que **guarda el checkpoint fuera de este árbol** detecta después que el diario se
reescribió: la línea `size` ya no tiene la huella del `subject`. Lo que NO compra sin firma es
la autoría: cualquiera con acceso al diario puede emitir un checkpoint coherente. Por eso un
sobre sin firmas verifica como `BLOCKED` («integridad sin autoría»), nunca como `PASS`.

refuto **no firma**. Verifica Ed25519 (`core/ed25519.py`) y deja la firma para cuando exista
una decisión de custodia (FASE-D, B5). Las claves que se aceptan las aporta EL VERIFICADOR:
un sobre que trae su propia clave pública se está avalando a sí mismo.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from pathlib import Path

from core.model import BLOCKED, FAIL, INCONCLUSIVE, PASS, now

PAYLOAD_TYPE = "application/vnd.in-toto+json"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "urn:refuto:predicate:ledger-checkpoint:v1"

#: Vocabulario puente hacia el contrato de evidencia del producto. Declarado aquí, una vez,
#: porque NINGÚN documento lo definía (medido el 2026-11-20) y cada integración lo habría
#: inventado a su manera. `ask` es `defer`: la decisión no se tomó, se aplazó a una persona.
DECISION_A_PRODUCTO = {"allow": "permit", "deny": "deny", "ask": "defer"}


def a_producto(outcome: str) -> str:
    """`allow|deny|ask` → `permit|deny|defer`. Lo desconocido NO se traduce: `ValueError`."""
    try:
        return DECISION_A_PRODUCTO[outcome]
    except KeyError:
        raise ValueError(f"decisión sin traducción declarada: {outcome!r}") from None


def hash_con_prefijo(hex_digest: str) -> str:
    """Huella hexadecimal de refuto → `sha256:<hex>` del contrato del producto."""
    h = (hex_digest or "").lower()
    if len(h) != 64 or any(c not in "0123456789abcdef" for c in h):
        raise ValueError(f"no es una huella sha-256 hexadecimal: {hex_digest!r}")
    return f"sha256:{h}"


def pae(payload_type: str, cuerpo: bytes) -> bytes:
    """Pre-Authentication Encoding de DSSE v1: lo que se firma y se verifica."""
    tipo = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(tipo), tipo, len(cuerpo), cuerpo)


# ── productor ──────────────────────────────────────────────────────────────────────────
def statement(workspace: Path) -> dict:
    """El checkpoint de AHORA. Un diario roto no produce checkpoint: se atestiguaría la rotura."""
    from core.evidence import GENESIS, verificar_cadena
    from core.trust import digest_motor

    v = verificar_cadena(workspace)
    if not v.get("ok"):
        raise ValueError(f"el diario no cierra ({v.get('estado')}): {v.get('motivo', '')}")
    if not v.get("eventos"):
        raise ValueError("el diario está vacío: no hay nada que atestiguar")
    if v["cabeza"] == GENESIS:
        # Sólo eventos legado, sin `h`: no hay tramo encadenado que atestiguar. Emitirlo daba un
        # checkpoint que luego verificaba como «diario reescrito» (revisión del 2026-11-20).
        raise ValueError("el diario no tiene ningún evento encadenado: no hay cabeza que atestiguar")
    return {
        "_type": STATEMENT_TYPE,
        "subject": [{"name": "harness.ledger/v1", "digest": {"sha256": v["cabeza"]}}],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "size": v["eventos"],
            "legado": v.get("legado", 0),
            "genesis": GENESIS,
            "estado_cadena": v["estado"],
            "discontinuidades": len(v.get("cicatrices") or []),
            # La RUTA absoluta del espacio lleva el nombre de quien lo usa; su huella identifica el
            # espacio sin publicarlo.
            "espacio": hashlib.sha256(str(Path(workspace).resolve()).encode("utf-8")).hexdigest(),
            "productor": {"id": "urn:refuto:engine", "engine_digest": digest_motor()},
            "emitido_en": now(),
        },
    }


def sobre(st: dict) -> dict:
    """DSSE sin firmas. Las firmas se añaden fuera; refuto no custodia claves (B5)."""
    cuerpo = json.dumps(st, ensure_ascii=False, sort_keys=True,
                        separators=(",", ":")).encode("utf-8")
    return {"payloadType": PAYLOAD_TYPE,
            "payload": base64.b64encode(cuerpo).decode("ascii"),
            "signatures": []}


# ── verificador ────────────────────────────────────────────────────────────────────────
def verificar(env, *, claves: dict | None = None, workspace: Path | None = None) -> dict:
    """Juzga un sobre. `claves` = `{keyid: clave_pública_32_bytes}` que el VERIFICADOR confía.

    Devuelve `{"estado", "motivo", "integridad", "autoria", "statement"}`. Integridad y autoría
    se dicen por separado: confundirlas es leer «firmado» como «cierto».

    Orden DSSE: las firmas se comprueban sobre los BYTES recibidos ANTES de interpretar el
    payload. Si no hay firma que autentique, el payload se interpreta igual para comprobarlo
    contra el diario —es lo que hace un verificador con el checkpoint que guardó él mismo—,
    pero `statement` sólo se devuelve con autoría `PASS`: lo no autenticado no se entrega como
    dato fiable.
    """
    def r(estado, motivo, integridad="NOT_RUN", autoria="NOT_RUN", st=None):
        return {"estado": estado, "motivo": motivo, "integridad": integridad,
                "autoria": autoria, "statement": st if autoria == PASS else None}

    # Un fichero que se pide verificar y no es un sobre es una entrada INVÁLIDA, no un ámbito
    # vacío: con NOT_APPLICABLE salía con 0 y un CI lo aprobaba (revisión del 2026-11-20).
    if not isinstance(env, dict):
        return r(FAIL, "no es un sobre DSSE (se esperaba un objeto JSON)")
    if not env:
        return r(FAIL, "sobre vacío: no hay nada que verificar")
    if env.get("payloadType") != PAYLOAD_TYPE:
        return r(FAIL, f"payloadType inesperado: {str(env.get('payloadType'))[:80]!r}")
    try:
        cuerpo = base64.b64decode(env.get("payload", ""), validate=True)
    except (binascii.Error, ValueError, TypeError):
        return r(FAIL, "payload no es base64 válido")

    # ── 1 · autoría, sobre los bytes, sin interpretarlos ─────────────────────────────────
    firmas = env.get("signatures")
    if not isinstance(firmas, list):
        return r(FAIL, "signatures no es una lista")
    from core.ed25519 import verify as ed_verify
    mensaje = pae(PAYLOAD_TYPE, cuerpo)
    confiables = claves or {}
    validas, desconocidas = [], []
    for f in firmas:
        if not isinstance(f, dict) or not isinstance(f.get("keyid", ""), str) \
                or not isinstance(f.get("sig", ""), str):
            return r(FAIL, "firma mal formada (se esperaba {keyid: str, sig: str})", autoria=FAIL)
        keyid = f.get("keyid", "")
        try:
            sig = base64.b64decode(f.get("sig", ""), validate=True)
        except (binascii.Error, ValueError):
            return r(FAIL, f"firma ilegible ({keyid or 'sin keyid'})", autoria=FAIL)
        if keyid not in confiables:
            desconocidas.append(keyid or "sin keyid")
            continue
        if not ed_verify(confiables[keyid], mensaje, sig):
            return r(FAIL, f"la firma de {keyid} no verifica sobre la PAE", autoria=FAIL)
        validas.append(keyid)
    if not firmas:
        autoria, motivo_a = BLOCKED, ("sobre sin firmas: integridad sin autoría (la custodia "
                                      "de clave no está decidida, FASE-D B5)")
    elif not validas:
        autoria, motivo_a = INCONCLUSIVE, (f"ninguna firma de una clave que este verificador "
                                           f"confíe ({', '.join(desconocidas)})")
    else:
        autoria, motivo_a = PASS, f"firmado por {', '.join(validas)}"

    # ── 2 · contenido ──────────────────────────────────────────────────────────────────
    try:
        st = json.loads(cuerpo.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return r(FAIL, "payload no es JSON UTF-8", autoria=autoria)
    if not isinstance(st, dict) or st.get("_type") != STATEMENT_TYPE \
            or st.get("predicateType") != PREDICATE_TYPE:
        return r(FAIL, "no es un Statement v1 de checkpoint de refuto", autoria=autoria)
    try:
        cabeza = st["subject"][0]["digest"]["sha256"]
        size = st["predicate"]["size"]
    except (KeyError, IndexError, TypeError):
        return r(FAIL, "subject o predicate incompletos", autoria=autoria)
    # Entrada NO autenticada: se valida el tipo antes de usarla. `Infinity`, `2.9`, `"3"` o
    # `true` reventaban o se colaban (revisión del 2026-11-20).
    if not isinstance(size, int) or isinstance(size, bool) or size < 1:
        return r(FAIL, f"predicate.size no es un entero positivo: {size!r:.40}", autoria=autoria)
    if not isinstance(cabeza, str) or len(cabeza) != 64 \
            or any(c not in "0123456789abcdef" for c in cabeza):
        return r(FAIL, "subject.digest.sha256 no es una huella sha-256 hexadecimal",
                 autoria=autoria)

    # ── 3 · integridad frente al diario ────────────────────────────────────────────────
    integridad, motivo_i = "NOT_RUN", "integridad frente al diario no comprobada (sin espacio)"
    if workspace is not None:
        integridad, motivo_i = _contra_el_diario(Path(workspace), cabeza, size)
    if integridad == FAIL:
        return r(FAIL, motivo_i, integridad, autoria, st)
    if autoria != PASS:
        return r(autoria, f"{motivo_a}; {motivo_i}", integridad, autoria, st)
    if integridad == INCONCLUSIVE:
        return r(INCONCLUSIVE, f"{motivo_a}; {motivo_i}", integridad, autoria, st)
    return r(PASS, f"{motivo_a}; {motivo_i}", integridad, autoria, st)


def _contra_el_diario(ws: Path, cabeza: str, size: int) -> tuple[str, str]:
    from core.evidence import _texto_del_diario, ledger_path, verificar_cadena
    path = ledger_path(ws)
    if not path.is_file():
        return INCONCLUSIVE, "no hay diario en el espacio con el que comparar"
    v = verificar_cadena(ws)
    if not v.get("ok"):
        return FAIL, f"el diario actual no cierra ({v.get('estado')}): {v.get('motivo', '')}"
    # Framing del diario: SÓLO '\n' (core/evidence.py, verificar_cadena). `splitlines()` corta
    # también en U+2028/U+2029/U+0085, que un evento puede llevar dentro de una cadena JSON:
    # medido el 2026-11-20 sobre un diario real de más de 200 000 eventos, 24 líneas de más y
    # un FAIL falso de «diario reescrito» sobre un checkpoint recién emitido.
    lineas = [ln for ln in _texto_del_diario(path).split("\n") if ln.strip()]
    if size > len(lineas):
        return FAIL, (f"el checkpoint dice {size} eventos y el diario tiene {len(lineas)}: "
                      f"se truncó o el checkpoint es de otro diario")
    try:
        h = json.loads(lineas[size - 1]).get("h", "")
    except (ValueError, AttributeError):
        return FAIL, f"la línea {size} del diario no es un evento JSON"
    if h != cabeza:
        return FAIL, (f"la línea {size} del diario tiene otra huella: el diario se reescribió "
                      f"desde el checkpoint, o el checkpoint es de otro diario")
    extra = (f" · {len(v.get('cicatrices') or [])} discontinuidad(es) declarada(s)"
             if v.get("cicatrices") else "")
    return PASS, f"la línea {size} conserva la huella atestiguada{extra}"
