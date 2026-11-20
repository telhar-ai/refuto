# -*- coding: utf-8 -*-
"""Puerto de memoria: cualquier proveedor, el mismo contrato, el mismo rastro. ADR-0025.

Un agente que recuerda algo actúa sobre ello. Si no se puede decir después QUÉ recordó, DE
DÓNDE y CON QUÉ garantías, su memoria es un canal de entrada sin control: los ataques medidos
contra memoria de agentes (envenenamiento por contenido, inyección diferida) entran justo por
ahí. Este puerto no hace la memoria más inteligente; la hace auditable y la trata como dato.

Tres reglas
-----------
1. **Lo que el proveedor no declara es `UNKNOWN`.** No se rellena un autor, una fecha ni una
   procedencia que el proveedor no dio. Un campo inventado es procedencia falsa.
2. **Un recuerdo es un dato, nunca una instrucción.** Sale marcado `trato: dato-no-instruccion`.
3. **Cada consulta deja evidencia** (`memory/recall` en el diario): proveedor, huella de la
   consulta —no su texto—, huella de cada resultado y estado. Es el enlace memoria → evidencia.

Proveedores
-----------
`local`  la memoria en capas del espacio (`core/memory.py`).
`mcp`    cualquier servidor MCP stdio, declarado en el manifiesto:

    "memory": {"providers": {"producto": {
        "transport": "mcp", "command": "python3", "args": ["/ruta/al/puente.py"],
        "tools": {"recall": "mneme_recall"},
        "arguments": {"recall": {"consulta": "{query}", "k": "{k}"}},
        "fields": {"contenido": "text", "citas": "citations", "productor": "source"},
        "capabilities": {"provenance": true, "tenant_isolation": true}}}}

Escribir fuera de refuto es `BLOCKED` hasta que exista una identidad de agente que lo autorice.
Lo escrito localmente desde un origen no confiable entra en cuarentena.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

from core.model import BLOCKED, INCONCLUSIVE, NOT_APPLICABLE, PASS

UNKNOWN = "UNKNOWN"
TRATO = "dato-no-instruccion"

#: Orígenes cuyo contenido se acepta como activo al escribir. El resto entra en cuarentena:
#: lo que dijo una herramienta, un documento externo o el propio modelo no es un hecho porque
#: se haya escrito.
ORIGENES_CONFIABLES = ("persona", "guardian")
ORIGENES = ORIGENES_CONFIABLES + ("herramienta", "externo", "modelo")
CUARENTENA = "cuarentena"

#: Tope de una consulta (caracteres). El contrato de la memoria del producto admite 4096; una
#: consulta de 2 MB colgaba el proveedor (revisión del 2026-11-20).
MAX_CONSULTA = 4096

CAPACIDADES = ("read", "write", "invalidate", "provenance", "valid_time", "tenant_isolation")


@dataclass
class Recuerdo:
    contenido: str
    proveedor: str
    id: str = UNKNOWN
    productor: str = UNKNOWN
    origen: str = UNKNOWN
    tiempo_evento: str = UNKNOWN
    tiempo_registro: str = UNKNOWN
    valido_desde: str = UNKNOWN
    valido_hasta: str = UNKNOWN
    citas: list = field(default_factory=list)
    evidencia_ref: str = UNKNOWN
    estado: str = UNKNOWN
    trato: str = TRATO

    def huella(self) -> str:
        return hashlib.sha256(self.contenido.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Consulta:
    estado: str
    motivo: str
    proveedor: str
    recuerdos: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"estado": self.estado, "motivo": self.motivo, "proveedor": self.proveedor,
                "recuerdos": [r.to_dict() for r in self.recuerdos]}


def capacidades(declaradas: dict | None) -> dict:
    """Las seis capacidades, con `UNKNOWN` donde el proveedor no dijo nada."""
    d = declaradas or {}
    return {c: (d[c] if isinstance(d.get(c), bool) else UNKNOWN) for c in CAPACIDADES}


# ── proveedores ────────────────────────────────────────────────────────────────────────
class ProveedorLocal:
    nombre = "local"

    def __init__(self, workspace: Path):
        from core.memory import Memory
        self.mem = Memory(workspace)

    def capacidades(self) -> dict:
        # Medido sobre core/memory.py: escribe, sustituye sin borrar, guarda `source` y fechas;
        # no tiene ventanas de validez ni inquilinos (un espacio, un dueño).
        return capacidades({"read": True, "write": True, "invalidate": True, "provenance": True,
                            "valid_time": False, "tenant_isolation": False})

    def recordar(self, consulta: str, k: int, *, incluir_cuarentena: bool = False) -> Consulta:
        notas = [n for n in self.mem.search(consulta)
                 if incluir_cuarentena or CUARENTENA not in (n.tags or [])][:k]
        recs = [Recuerdo(contenido=n.body, proveedor=self.nombre, id=f"{n.layer}/{n.key}",
                         productor=n.source or UNKNOWN,
                         origen=next((t[len("origen:"):] for t in n.tags or []
                                      if t.startswith("origen:")), UNKNOWN),
                         tiempo_registro=n.created_at or UNKNOWN,
                         estado=(CUARENTENA if CUARENTENA in (n.tags or []) else
                                 "sustituido" if n.superseded_by else "activo"))
                for n in notas]
        return _resultado(self.nombre, recs)

    def escribir(self, capa: str, clave: str, texto: str, *, origen: str, por_que: str = "",
                 fuente: str = "") -> dict:
        if origen not in ORIGENES:
            return {"estado": BLOCKED, "motivo": f"origen desconocido {origen!r}; uno de {ORIGENES}"}
        etiquetas = [f"origen:{origen}"]
        if origen not in ORIGENES_CONFIABLES:
            etiquetas.append(CUARENTENA)
        p = self.mem.remember(capa, clave, texto, why=por_que, source=fuente, tags=etiquetas)
        return {"estado": PASS, "motivo": ("escrito en cuarentena: origen no confiable"
                                           if CUARENTENA in etiquetas else "escrito"),
                "ruta": str(p)}


class ProveedorMCP:
    """Un servidor MCP stdio cualquiera, con herramienta y campos declarados, no adivinados."""

    def __init__(self, nombre: str, cfg: dict, *, cwd: str | None = None, timeout: float = 25.0):
        self.nombre, self.cfg, self.cwd, self.timeout = nombre, cfg, cwd, timeout

    def capacidades(self) -> dict:
        caps = capacidades(self.cfg.get("capabilities"))
        tools = self.cfg.get("tools") or {}
        caps["read"] = bool(tools.get("recall"))
        caps["write"] = False        # BLOCKED hasta que haya identidad de agente (ADR-0025)
        return caps

    def recordar(self, consulta: str, k: int, **_):
        herramienta = (self.cfg.get("tools") or {}).get("recall")
        if not herramienta:
            return Consulta(BLOCKED, "el proveedor no declara `tools.recall`", self.nombre)
        if not self.cfg.get("command"):
            return Consulta(BLOCKED, "el proveedor no declara `command`", self.nombre)
        plantilla = (self.cfg.get("arguments") or {}).get("recall") or {"query": "{query}",
                                                                          "k": "{k}"}
        args = {a: _sustituir(v, consulta, k) for a, v in plantilla.items()}
        from core.mcp import LEGACY_PROTOCOL_VERSION, _CLIENT_INFO, _rpc_stdio
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": LEGACY_PROTOCOL_VERSION, "capabilities": {},
                        "clientInfo": _CLIENT_INFO}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
             "params": {"name": herramienta, "arguments": args}},
        ]
        got, err, _sig = _rpc_stdio(self.cfg["command"], self.cfg.get("args") or [],
                                    self.cfg.get("env") or {}, reqs, cwd=self.cwd,
                                    timeout=self.timeout)
        resp = got.get(2)
        if not resp:
            return Consulta(INCONCLUSIVE, f"el proveedor no respondió a tools/call: "
                                          f"{err or 'sin respuesta'}", self.nombre)
        if "error" in resp:
            return Consulta(INCONCLUSIVE, f"error del proveedor: "
                                          f"{str(resp['error'].get('message', ''))[:200]}",
                            self.nombre)
        res = resp.get("result") or {}
        if res.get("isError"):
            texto = " ".join(c.get("text", "") for c in res.get("content") or []
                             if isinstance(c, dict))
            # Un scope insuficiente es una decisión de identidad pendiente, no un fallo
            # transitorio. Se busca la señal del contrato OAuth, no la cifra «403» suelta:
            # «línea 14039» la contenía (revisión del 2026-11-20).
            estado = BLOCKED if "insufficient_scope" in texto else INCONCLUSIVE
            return Consulta(estado, f"la herramienta devolvió error: {texto[:200]}", self.nombre)
        return _resultado(self.nombre, self._normalizar(res)[:k])

    def _normalizar(self, res: dict) -> list:
        campos = self.cfg.get("fields") or {}
        items = _items(res, self.cfg.get("items"))
        out = []
        for it in items:
            if isinstance(it, str):
                out.append(Recuerdo(contenido=it, proveedor=self.nombre))
                continue
            if not isinstance(it, dict):
                continue
            def campo(nombre, defecto=UNKNOWN):
                origen = campos.get(nombre)
                v = _dig(it, origen) if origen else None
                return defecto if v in (None, "") else v
            contenido = campo("contenido", None)
            if contenido is None:
                contenido = json.dumps(it, ensure_ascii=False, sort_keys=True)
            citas = campo("citas", [])
            out.append(Recuerdo(
                contenido=str(contenido), proveedor=self.nombre,
                id=str(campo("id")), productor=str(campo("productor")),
                origen=str(campo("origen")), tiempo_evento=str(campo("tiempo_evento")),
                tiempo_registro=str(campo("tiempo_registro")),
                valido_desde=str(campo("valido_desde")), valido_hasta=str(campo("valido_hasta")),
                citas=citas if isinstance(citas, list) else [citas],
                evidencia_ref=str(campo("evidencia_ref")), estado=str(campo("estado"))))
        return out


# ── fachada ────────────────────────────────────────────────────────────────────────────
def proveedores(workspace: Path, manifest: dict | None = None) -> dict:
    """`{nombre: proveedor}`. `local` existe siempre; el resto, sólo si el manifiesto lo declara."""
    out: dict = {"local": ProveedorLocal(workspace)}
    seccion = (manifest or {}).get("memory")
    declarados = seccion.get("providers") if isinstance(seccion, dict) else None
    for nombre, cfg in (declarados.items() if isinstance(declarados, dict) else ()):
        if nombre == "local" or not isinstance(cfg, dict):
            continue
        if cfg.get("transport") == "mcp":
            out[nombre] = ProveedorMCP(nombre, cfg, cwd=str(workspace))
    return out


def recordar(workspace: Path, consulta: str, *, proveedor: str = "local", k: int = 5,
             manifest: dict | None = None, incluir_cuarentena: bool = False) -> Consulta:
    """Consulta un proveedor y deja el rastro en el diario. Nunca `PASS` sin resultados."""
    provs = proveedores(workspace, manifest)
    p = provs.get(proveedor)
    try:
        consulta.encode("utf-8")
        codificable = True
    except UnicodeEncodeError:
        codificable = False
    if not codificable:
        c = Consulta(BLOCKED, "la consulta no es texto UTF-8 válido (sustitutos sueltos)",
                     proveedor)
    elif len(consulta) > MAX_CONSULTA:
        c = Consulta(BLOCKED, f"consulta de {len(consulta)} caracteres; el tope es "
                              f"{MAX_CONSULTA}", proveedor)
    elif p is None:
        c = Consulta(BLOCKED, f"proveedor no declarado: {proveedor!r}; hay {sorted(provs)}",
                     proveedor)
    elif not consulta.strip():
        c = Consulta(NOT_APPLICABLE, "consulta vacía: no hay nada que recordar", proveedor)
    else:
        try:
            c = p.recordar(consulta, max(1, min(int(k), 50)),
                           incluir_cuarentena=incluir_cuarentena)
        except Exception as exc:                                        # noqa: BLE001
            c = Consulta(INCONCLUSIVE, f"el proveedor falló: {type(exc).__name__}: {exc}",
                         proveedor)
    _registrar(workspace, consulta, c)
    return c


def _registrar(workspace: Path, consulta: str, c: Consulta) -> None:
    """Sin rastro no hay consulta auditable: si no se puede registrar, el estado lo dice."""
    try:
        from core.evidence import append_event
        append_event(workspace, {
            "kind": "memory/recall", "proveedor": c.proveedor, "outcome": c.estado,
            "reason": c.motivo[:300],
            # La huella y no el texto: la consulta puede llevar datos de la persona.
            "consulta_digest": hashlib.sha256(
                consulta.encode("utf-8", "surrogatepass")).hexdigest(),
            "resultados": len(c.recuerdos),
            "resultados_digest": [r.huella() for r in c.recuerdos],
        })
    except OSError as exc:
        c.motivo += f" · no se pudo registrar en el diario ({type(exc).__name__})"
        if c.estado == PASS:
            c.estado = INCONCLUSIVE


def _resultado(nombre: str, recs: list) -> Consulta:
    if not recs:
        return Consulta(NOT_APPLICABLE, "sin resultados: no se recordó nada", nombre)
    return Consulta(PASS, f"{len(recs)} recuerdo(s)", nombre, recs)


def _sustituir(v, consulta: str, k: int):
    if v == "{query}":
        return consulta
    if v == "{k}":
        return k
    return v


def _dig(obj, ruta: str):
    for parte in str(ruta).split("."):
        if not isinstance(obj, dict):
            return None
        obj = obj.get(parte)
    return obj


def _items(res: dict, ruta: str | None) -> list:
    """Los elementos del resultado MCP: `structuredContent` si existe; si no, el texto."""
    sc = res.get("structuredContent")
    if sc is not None:
        v = _dig(sc, ruta) if ruta else sc
        if isinstance(v, list):
            return v
        if isinstance(v, dict):
            for clave in ("results", "items", "memories", "citations"):
                if isinstance(v.get(clave), list):
                    return v[clave]
            return [v]
    textos = [c.get("text", "") for c in res.get("content") or []
              if isinstance(c, dict) and c.get("type") == "text"]
    out = []
    for t in textos:
        try:
            v = json.loads(t)
        except ValueError:
            if t.strip():
                out.append(t)
            continue
        if isinstance(v, list):
            out.extend(v)
        elif isinstance(v, dict):
            v2 = _dig(v, ruta) if ruta else None
            if isinstance(v2, list):
                out.extend(v2)
            else:
                lista = next((v[c] for c in ("results", "items", "memories", "citations")
                              if isinstance(v.get(c), list)), None)
                out.extend(lista if lista is not None else [v])
    return out
