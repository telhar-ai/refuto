# -*- coding: utf-8 -*-
"""¿Ocurrió lo que el guardián denegó? Observador de contradicciones (brecha G5).

`deny` es una recomendación que el runtime honra; no es una barrera. Un proceso con el mismo
uid que el guardián puede escribir igual por otra vía, y entonces el diario afirma `deny`
sobre un efecto que SÍ sucedió. Esto no lo impide —eso exige separar uid, ver
`docs/assurance/FORMAL-MODEL.md` §6.2—: lo hace DETECTABLE.

Cómo
----
1. Al registrar un `deny` de escritura, el guardián guarda la huella del destino
   (`huella_objetivo`: si existía y el sha256 de su contenido).
2. `observar(workspace)` relee los `deny` con huella y compara con el estado actual. Si el
   destino cambió y ninguna escritura PERMITIDA posterior sobre esa ruta lo explica, emite
   `efecto/contradiccion`. Una contradicción ya anotada no se repite.
3. Se invoca en cada `PostToolUse` (`core.guard._main_post`) sobre la cola reciente del diario
   y se puede invocar entera a demanda.

Límite declarado: detecta el cambio de CONTENIDO de un fichero denegado entre la denegación y
la observación. No ve un cambio que se revierte antes de observar, ni efectos que no son un
fichero con ruta (una orden de red, por ejemplo).
"""

from __future__ import annotations

import hashlib
from pathlib import Path

KIND = "efecto/contradiccion"
#: Más allá de esto no se calcula la huella: un `deny` no puede costar leer un fichero enorme.
_MAX_BYTES = 8 * 1024 * 1024
#: Cola del diario que mira el gancho posterior. Medido el 2026-11-19: el diario de un espacio
#: real ocupaba 227 MB (208 264 eventos) y leerlo entero costaba 2,7 s; eso en CADA herramienta
#: no es aceptable. 2 MB cubren miles de decisiones recientes. La lectura entera queda para la
#: invocación a demanda (`observar(ws)` sin `cola_bytes`).
COLA_BYTES = 2 * 1024 * 1024


def huella(ruta: Path) -> dict:
    """`{"existe", "sha256"}` del destino; `sha256` vacío si no se pudo leer o es enorme."""
    try:
        if not ruta.is_file():
            return {"existe": ruta.exists(), "sha256": ""}
        if ruta.stat().st_size > _MAX_BYTES:
            return {"existe": True, "sha256": "", "motivo": "demasiado grande"}
        return {"existe": True, "sha256": hashlib.sha256(ruta.read_bytes()).hexdigest()}
    except OSError as exc:
        return {"existe": None, "sha256": "", "motivo": type(exc).__name__}


def _ruta(workspace: Path, objetivo: str) -> Path:
    p = Path(objetivo)
    return p if p.is_absolute() else workspace / p


def _cola(workspace: Path, cola_bytes: int) -> list:
    """Los eventos de los últimos `cola_bytes` del diario, sin leer el resto del fichero."""
    import json
    from core.evidence import ledger_path

    path = ledger_path(workspace)
    if not path.is_file():
        return []
    with path.open("rb") as f:
        tam = f.seek(0, 2)
        f.seek(max(0, tam - cola_bytes))
        datos = f.read()
    lineas = datos.split(b"\n")
    if tam > cola_bytes:
        lineas = lineas[1:]                       # la primera puede venir cortada
    out = []
    for linea in lineas:
        try:
            ev = json.loads(linea.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            continue
        if isinstance(ev, dict):
            out.append(ev)
    return out


def observar(workspace: Path, *, cola_bytes: int | None = None) -> list:
    """Emite y devuelve las contradicciones nuevas.

    Sin `cola_bytes`, relee el diario entero. Con él, sólo su cola: es lo que usa el gancho.
    """
    from core.evidence import append_event, read_events

    workspace = Path(workspace).resolve()
    eventos = read_events(workspace) if cola_bytes is None else _cola(workspace, cola_bytes)
    ya = {(e.get("deny_ts"), e.get("target")) for e in eventos if e.get("kind") == KIND}
    nuevas = []
    for i, e in enumerate(eventos):
        if (e.get("kind") != "policy/decision" or e.get("outcome") != "deny"
                or not isinstance(e.get("huella_objetivo"), dict) or not e.get("target")):
            continue
        antes = e["huella_objetivo"]
        if antes.get("existe") is None or (antes.get("existe") and not antes.get("sha256")):
            continue                              # no hay con qué comparar: no se afirma nada
        clave = (e.get("ts"), e["target"])
        if clave in ya:
            continue
        # Una escritura PERMITIDA posterior sobre la misma ruta explica el cambio.
        if any(x.get("kind") == "policy/decision" and x.get("outcome") == "allow"
               and x.get("target") == e["target"] for x in eventos[i + 1:]):
            continue
        ahora = huella(_ruta(workspace, e["target"]))
        if (ahora.get("existe"), ahora.get("sha256")) == (antes.get("existe"), antes.get("sha256")):
            continue
        ev = {"kind": KIND, "deny_ts": e.get("ts"), "target": e["target"],
              "runtime": e.get("runtime", ""), "tool": e.get("tool", ""),
              "rule": e.get("rule", ""), "antes": antes, "despues": ahora,
              "detalle": "el guardián denegó esta escritura y el destino cambió igual: el "
                         "diario registra «deny» sobre un efecto que sí ocurrió"}
        append_event(workspace, ev)
        nuevas.append(ev)
        ya.add(clave)
    return nuevas
