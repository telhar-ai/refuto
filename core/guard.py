# -*- coding: utf-8 -*-
"""El guardián. Un solo programa; todos los ganchos de todos los runtimes lo invocan.

    python3 -m core.guard --runtime {kiro|claude|codex|gemini|opencode|antigravity} --stdin

Lee por la entrada estándar la carga del gancho —que tiene forma distinta en cada runtime—, la
normaliza, aplica la política canónica y responde en el dialecto que ese runtime entiende.

Por qué un solo programa
------------------------
Porque la alternativa comprobada fue tener la regla escrita en dos vocabularios y aplicada en
uno (H-03). Traducir la CARGA es un problema de veinte líneas por runtime; traducir la REGLA es
un problema que diverge. Se traduce la carga.

Cómo responde cada runtime:

    claude    JSON en stdout con `hookSpecificOutput.permissionDecision` ∈ {allow, deny, ask}
              y salida 0. Salida 2 también bloquea, con stderr al modelo.
    codex     MISMA carga de entrada que Claude y respuesta DISTINTA: declara el enum entero
              e implementa `deny` solo. Aprobar es callarse. Ver `core/dialect.py`.
    kiro      salida ≠ 0 bloquea; stderr explica.
    gemini    salida ≠ 0 bloquea; stderr explica.
    antigravity  JSON en stdout `{"decision": allow|deny|ask, "reason"}`, salida 0 siempre
              (el código de salida no está documentado: ver core/antigravity.py).

Este módulo NO serializa: decide. La traducción de la decisión al protocolo de cada runtime
vive en `core/dialect.py`, y está separada porque mezclarlas costó un fallo abierto — la
traducción de Codex corría antes que la escalada por auditoría interrumpida, y `ask` en
Codex ejecuta. Un runtime sin dialecto declarado se bloquea; no se aproxima al más parecido.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path

from core import dialect
from core.policy import (ALLOW, ASK, DENY, Decision, PoliticaIlegible, Policy,
                         decide_command, decide_write)
from core.proc import euid, force_utf8_io

#: Cómo se llama, en cada runtime, el campo que trae la ruta y el contenido.
#: Herramientas que ESCRIBEN, por runtime. Una de éstas sin ruta legible no es una llamada
#: inocua: es una escritura que no se pudo examinar.
#:
#: Los nombres NO se inventan aquí — se toman de donde el repositorio ya los declaraba, y por
#: eso esto no es una segunda política sino la misma, hecha consultable desde el guardián:
#:
#:     claude     `core.wire.CLAUDE_MATCHER` menos `Bash`, que necesita orden y no ruta
#:     kiro       `adapters.kiro.KIRO_WRITE_TOOLS`, más la variante `fsWrite` del IDE que
#:                `core/policy.py` documenta en su encabezado
#:     gemini     el matcher de `adapters/gemini.py`
#:     opencode   la clave `edit` de `adapters/opencode.py`
#:
#: Cobertura declarada: lo que no está aquí NO se exige. Un runtime cuyo nombre de herramienta
#: de escritura no figure queda fuera de esta comprobación, y decirlo es parte del contrato —
#: es la diferencia entre un PASS de alcance declarado y uno universal que nadie midió.
_ESCRITURA = {
    # Codex escribe ficheros con `apply_patch`, no con `Write`. Declararla aquí es lo que
    # hace que `evaluate` le exija una ruta en vez de aprobarla por no reconocerla.
    "codex": ("apply_patch", "Write", "Edit", "MultiEdit", "NotebookEdit"),
    "claude": ("Write", "Edit", "MultiEdit", "NotebookEdit"),
    # Kiro CLI V3 (medido 3.5.0, 2026-11-19): `fs_write` trae `text`; `str_replace` edita en
    # sitio con `newStr`. El borrado no tiene herramienta propia: va por `execute_bash`.
    "kiro": ("fs_write", "fsWrite", "str_replace", "strReplace", "fsReplace", "fsAppend"),
    "gemini": ("write_file", "replace", "edit"),
    # OpenCode 2.1.1 (medido en binario y sesión real, 2026-11-19): `patch` reemplaza a
    # `apply_patch` y transporta el sobre completo en `input.patchText`.
    "opencode": ("edit", "write", "patch", "apply_patch"),
}

#: Herramientas de SHELL por runtime: su orden es el dato que decide. Una de éstas sin orden
#: legible no es una llamada inocua (G3, medido el 2026-11-19: `{"tool_name":"Bash",
#: "tool_input":{"cmd":"rm -rf /"}}` salía `allow` en los cuatro runtimes). Mismos nombres que
#: los matchers de cada adaptador; lo que no figure aquí no se exige.
_ORDEN = {
    "claude": ("Bash",),
    "codex": ("Bash",),
    "kiro": ("execute_bash", "executeBash"),
    "gemini": ("run_shell_command",),
    "opencode": ("shell", "bash"),
}

def version_medida(runtime: str) -> str:
    """La versión del runtime contra la que se MIDIÓ su contrato de admisión (`schema_version`)."""
    import re
    texto = (_SHAPES.get(runtime) or {}).get("schema_version", "")
    m = re.search(r"(?:medido|verificado contra)\s+v?(\d+\.\d+(?:\.\d+)?)", texto)
    return m.group(1) if m else ""


def deriva_de_contrato(runtime: str, version_instalada: str) -> dict | None:
    """`None` si el runtime instalado es de la misma `mayor.menor` que la medida; si no, la deriva.

    R-05 dejó `schema_version` como dato que hace la deriva ATRIBUIBLE. Esto la hace DETECTABLE:
    `refuto doctor` lo llama con la versión que da la sonda. Sin versión legible no se afirma
    nada (ni deriva ni ausencia de ella).
    """
    import re
    medida = version_medida(runtime)
    m = re.search(r"(\d+)\.(\d+)", version_instalada or "")
    if not medida or not m:
        return None
    if tuple(int(x) for x in m.groups()) == tuple(int(x) for x in medida.split(".")[:2]):
        return None
    return {"runtime": runtime, "instalada": m.group(0), "medida": medida,
            "como_remedir": f"capture una carga real del gancho y páselela a "
                            f"`python3 -m core.guard --runtime {runtime} --stdin`; si los campos "
                            f"cambiaron, actualice `core.guard._SHAPES[\"{runtime}\"]` y su "
                            f"`schema_version`"}


#: Herramientas cuyo argumento principal es un sobre de parche unificado y no una ruta suelta.
_HERRAMIENTAS_SOBRE = {
    "codex": ("apply_patch",),
    "opencode": ("patch", "apply_patch"),
}

#: Herramientas de LECTURA con ruta obligatoria. Sin distinguirlas de una clave `path`
#: genérica, `evaluate` las evalúa como `decide_write` y bloquea leer `.harness/policy.json`
#: o archivos fuera del espacio (medido contra kiro-cli 3.5.0 y opencode 2.1.1, 2026-11-19).
_LECTURA_RUTA_OBLIGATORIA = {
    "codex": ("Read", "read_file"),
    "claude": ("Read",),
    "kiro": ("read_file", "fs_read", "fsRead"),
    "gemini": ("read_file",),
    "opencode": ("read",),
}

#: Herramientas de búsqueda/listado cuya `path` es opcional: si viene, se audita como lectura
#: (`secret_read_deny`); si falta, no exige ruta ni entra por escritura.
_LECTURA_RUTA_OPCIONAL = {
    "codex": ("Glob", "Grep", "LS"),
    "claude": ("Glob", "Grep", "LS"),
    "kiro": ("glob", "grep", "list_directory", "fs_list"),
    "gemini": ("glob", "search_file_content", "list_directory"),
    "opencode": ("glob", "grep", "list"),
}

_SHAPES = {
    # `codex` — medido el 2026-10-30 contra Codex 0.166.0. Su carga de `PreToolUse` es
    # ISOMORFA a la de Claude Code (mismas claves, mismo anidamiento). Lo único propio de la
    # ENTRADA es `apply_patch`: ver `_ESCRITURA` y `_rutas_apply_patch`.
    #
    # La SALIDA no es isomorfa, y esta tabla no la decide. Hasta el 2026-10-31 aquí ponía
    # «y entiende la misma respuesta `hookSpecificOutput`»: era falso y costó un fallo
    # abierto. Codex declara el enum entero e implementa `deny` solo; `allow` y `ask` son
    # «Hook Failed» y la herramienta se ejecuta igual. La tabla medida con efecto observable
    # y la traducción viven en `core/dialect.py`, que es el único sitio que serializa.
    #
    # `structured` describe la ENTRADA —si el runtime lee una respuesta en stdout— y ya no
    # elige la forma de la salida: eso lo hace el dialecto.
    "codex": {
        # Contrato de admisión: con qué carga se midió esta forma (G3). Una deriva del
        # runtime se detecta comparando contra ESTO; sin versión era indetectable.
        "schema_version": "codex hooks PreToolUse (forma de Claude Code) · medido 0.166.0, 2026-10-30",
        "tool": ("tool_name",),
        "path": ("tool_input.file_path", "tool_input.path", "tool_input.notebook_path"),
        "content": ("tool_input.content", "tool_input.new_string", "tool_input.new_source"),
        "command": ("tool_input.command",),
        "cwd": ("cwd",),
        "structured": True,
    },
    "claude": {
        # Contrato de admisión: con qué carga se midió esta forma (G3). Una deriva del
        # runtime se detecta comparando contra ESTO; sin versión era indetectable.
        "schema_version": "claude-code hooks PreToolUse (tool_name/tool_input) · medido 2.1.316, 2026-11-19",
        "tool": ("tool_name",),
        "path": ("tool_input.file_path", "tool_input.path", "tool_input.notebook_path"),
        "content": ("tool_input.content", "tool_input.new_string", "tool_input.new_source"),
        "command": ("tool_input.command",),
        "cwd": ("cwd",),
        "structured": True,
    },
    "kiro": {
        # Contrato de admisión: con qué carga se midió esta forma (G3). Una deriva del
        # runtime se detecta comparando contra ESTO; sin versión era indetectable.
        "schema_version": "kiro-cli hooks v1 V3 (tool_name/tool_input; IDE fsWrite) · medido 3.5.0, 2026-11-19",
        "tool": ("tool_name", "toolName", "name"),
        "path": ("tool_input.path", "toolInput.path", "input.path", "path", "arguments.path"),
        "content": ("tool_input.content", "toolInput.content", "input.content", "content",
                    "arguments.content", "tool_input.file_text", "arguments.file_text",
                    "tool_input.text", "tool_input.newStr"),
        "command": ("tool_input.command", "toolInput.command", "input.command", "command"),
        "cwd": ("cwd", "workspace"),
        "structured": False,
    },
    "gemini": {
        # Contrato de admisión: con qué carga se midió esta forma (G3). Una deriva del
        # runtime se detecta comparando contra ESTO; sin versión era indetectable.
        "schema_version": "gemini-cli hooks PreToolUse · adaptador verificado contra 0.55.1, 2026-08-27",
        "tool": ("tool_name", "toolName", "name"),
        "path": ("tool_input.file_path", "tool_input.absolute_path", "args.file_path",
                 "args.absolute_path", "path"),
        "content": ("tool_input.content", "args.content", "args.new_string", "content"),
        "command": ("tool_input.command", "args.command", "command"),
        "cwd": ("cwd",),
        "structured": False,
    },
    # `opencode` — 1.x mandaba `args.*`; 2.x (medido 2.1.1, 2026-11-19, evento de
    # `ctx.tool.hook("execute.before")`) manda `{"tool","input":{"path","content"|
    # "oldString"/"newString"|"command"}}`. Se leen las dos.
    "opencode": {
        # Contrato de admisión: con qué carga se midió esta forma (G3). Una deriva del
        # runtime se detecta comparando contra ESTO; sin versión era indetectable.
        "schema_version": "opencode plugin execute.before 2.x (tool/input) y 1.x (args) · medido 2.1.1, 2026-11-19",
        "tool": ("tool", "tool_name", "name"),
        "path": ("input.path", "input.filePath", "args.filePath", "args.path", "path"),
        "content": ("input.content", "input.newString", "args.content", "args.newString",
                    "content"),
        "command": ("input.command", "args.command", "command"),
        "patch": ("input.patchText", "args.patchText", "patchText"),
        "cwd": ("cwd",),
        "structured": False,
    },
}


#: El contenedor existe y no es un objeto: `{"tool_input": "…"}` cuando se buscaba
#: `tool_input.file_path`. No es lo mismo que no estar, y confundirlos era un bypass.
_MAL_CONTENEDOR = object()


def _dig(doc: dict, dotted: str, ausente=None):
    """Baja por una clave con puntos, distinguiendo TRES desenlaces.

        el valor            la clave existe y se llegó hasta ella
        `ausente`           algún tramo no está: la clave no se declaró
        `_MAL_CONTENEDOR`   un tramo ESTÁ y no es un objeto por el que se pueda bajar

    La tercera se añadió el 2026-09-25 al medir R-03. Antes, `{"tool_name": "Write",
    "tool_input": "/ws/gates/base.py"}` salía `allow`: `tool_input` no era un `dict`, la
    condición `not isinstance(node, dict)` lo trataba como «la clave no está», ninguna ruta se
    reconocía, y como el nombre de la herramienta SÍ se había leído, la carga se declaraba
    inocua. Una escritura al juez, aprobada por el contenedor equivocado.
    """
    node = doc
    for part in dotted.split("."):
        if not isinstance(node, dict):
            return _MAL_CONTENEDOR
        if part not in node:
            return ausente
        node = node[part]
    return node


#: Sentinela: la clave no estaba. Distinto de estar con un valor inservible, y `None` no
#: vale para distinguirlo porque `None` es justamente uno de los valores inservibles (JSON
#: `null`). Confundir los dos casos es el defecto R-03.
_SIN_CLAVE = object()


def _campo(doc: dict, keys) -> tuple[str, bool]:
    """El valor canónico de un campo, y si se encontró ILEGIBLE.

    El contrato de admisión, mínimo y explícito
    -------------------------------------------
    Un campo canónico es una **cadena no vacía** bajo alguna de las claves declaradas en
    `_SHAPES`. Tres situaciones, y las tres se responden distinto:

        ADMISIBLE   alguna clave trae una cadena no vacía      → ese valor
        AUSENTE     ninguna clave declarada está presente      → "", legítimo
        ILEGIBLE    alguna clave ESTÁ y su valor no sirve      → "", y se declara

    `ILEGIBLE` cubre `dict`, `list`, `int`, `float`, `bool`, `None`, la cadena vacía y el
    contenedor mal formado (`_MAL_CONTENEDOR`): `{"tool_input": "…"}` cuando se esperaba un
    objeto es una carga que no se pudo examinar, no una carga sin ruta.

    Por qué no se coacciona
    -----------------------
    Sería fácil sacar la ruta de `{"path": "…"}` o de `["…"]`. Está prohibido a propósito: si
    una representación ambigua se normaliza hasta parecerse a la canónica, obtiene los
    privilegios de la canónica, y entonces el contrato no lo fija quien escribió la política
    sino quien eligió la forma de la carga. Una representación que no es la canónica no se
    arregla: se declara inservible.

    El defecto que esto cierra (R-03, medido el 2026-09-25)
    -------------------------------------------------------
    `_first` filtraba por `isinstance(value, str)` y devolvía `""` tanto si la clave no estaba
    como si estaba con un `dict` dentro. `evaluate` veía `path=""`, no encolaba ninguna
    decisión, y como el NOMBRE de la herramienta sí se había reconocido, concluía «la carga no
    trae ruta ni orden que evaluar» → `allow`. Medido, con 13 representaciones de la misma
    escritura al juez: **10 admitidas**, y el diario anotando `Write · allow · target=''`.

    Es la pérdida de información convertida en aprobación: exactamente el ataque
    «entrada ambigua → normalización → se pierde el dato → validación → allow».
    """
    visto_inservible = False
    for key in keys:
        value = _dig(doc, key, _SIN_CLAVE)
        if value is _SIN_CLAVE:
            continue
        if isinstance(value, str) and value:
            # Una clave posterior legible resuelve el campo: `{"file_path": "", "path": "/x"}`
            # es ADMISIBLE, no ilegible. Lo ilegible es no haber podido resolverlo con ninguna.
            return value, False
        visto_inservible = True
    return "", visto_inservible


_APPLY_PATCH_DIRECTIVAS = ("*** Add File:", "*** Update File:",
                           "*** Delete File:", "*** Move to:")


def _rutas_apply_patch(texto: str) -> list:
    """Los ficheros que toca un sobre de `apply_patch`, en orden y sin repetir.

    El sobre es texto plano, una directiva por línea:

        *** Begin Patch
        *** Add File: ruta/al/fichero
        +contenido
        *** End Patch

    `*** Move to:` se incluye porque un renombrado ESCRIBE en el destino: mover algo a una
    ruta protegida es escribir en ella, y no contarlo deja abierta la misma puerta por otro
    verbo. Una línea sin ruta se ignora aquí y reaparece como ruta ausente en `evaluate`,
    que es quien sabe que una herramienta de escritura sin ruta no se aprueba.
    """
    rutas = []
    for linea in (texto or "").splitlines():
        linea = linea.strip()
        for d in _APPLY_PATCH_DIRECTIVAS:
            if linea.startswith(d):
                r = linea[len(d):].strip()
                if r and r not in rutas:
                    rutas.append(r)
                break
    return rutas


def _contenido_apply_patch(texto: str) -> str:
    """Las líneas que un sobre de `apply_patch` AÑADE, para poder mirarlas.

    Medido el 2026-10-31 contra el guardián vivo: una clave con forma de credencial dentro de un
    sobre pasaba sin que nadie la mirara.

        apply_patch  *** Add File: src/config.ts  +const k = "AKIA…"   →  allow
        Write        src/config.ts                 const k = "AKIA…"   →  deny

    `block_secret_content` se aplica en `decide_write`, que recibe `fact["content"]`; y
    `apply_patch` no trae `tool_input.content` —su contenido viaja DENTRO del sobre, igual que
    sus rutas—. Así que el control existía, se aplicaba, y en este canal no veía nada. Es el
    mismo defecto que `_rutas_apply_patch` cerró para las rutas, un campo más allá.

    Sólo las líneas `+`: lo que el parche BORRA no se escribe, y contarlo haría que quitar una
    credencial del código se rechazara por contener una credencial.
    """
    fuera = []
    for linea in (texto or "").splitlines():
        if linea.startswith("+") and not linea.startswith("+++"):
            fuera.append(linea[1:])
    return "\n".join(fuera)


def _native_identity(runtime: str, payload: dict) -> dict:
    """Reported hook identity, not authenticated provenance or logical retry identity.

    Only the documented Claude/Codex top-level fields are mapped. No ID is minted
    from input content, wall time or the last observed operation. Other dialects
    remain uninstrumented until their native contract is verified.
    """
    values = {"session_id": None, "tool_call_id": None}
    if runtime in ("claude", "codex"):
        for field, native in (("session_id", "session_id"), ("tool_call_id", "tool_use_id")):
            value = payload.get(native)
            if isinstance(value, str) and value.strip() and len(value) <= 512:
                values[field] = value
    values["identity_status"] = ("reported" if all(values.values()) else
                                  "incomplete" if any(values.values()) else "unavailable")
    return values


def normalize(runtime: str, payload: dict) -> dict:
    """Carga del gancho → hecho canónico. Sin esto, cada runtime traería su propia política.

    `carga_vacia` NO es lo mismo que «no reconocí nada»
    ----------------------------------------------------
    El mapeo de campos es por adivinación de nombres: `_first` prueba varias claves hasta que
    una casa. Eso es lo correcto para absorber variantes menores, y tiene un modo de fallo que
    hay que nombrar — si el runtime cambia el esquema de su carga, **ninguna** clave casa, el
    hecho sale con todos los campos vacíos, y un hecho vacío es indistinguible de una llamada
    que legítimamente no toca nada (`Read`, `Grep`).

    Medido el 2026-09-25 contra el guardián real, con la MISMA escritura a una ruta protegida:

        {"tool_name":"Write","tool_input":{"file_path":"gates/base.py"}}  →  deny
        {"toolName":"Write","input":{"filePath":"gates/base.py"}}         →  ALLOW
        {"evento":{"tipo":"write","destino":"gates/base.py"}}             →  ALLOW

    El runtime es un sistema externo que versiona su propio formato por su cuenta. El día que
    uno renombre un campo, el guardián deja de gobernar **en silencio y aprobando**.

    Por eso se distingue, y sólo se puede distinguir aquí: `carga_vacia` dice si el gancho no
    trajo nada —caso legítimo, se permite— frente a trajo algo y no se entendió, que no es una
    aprobación sino una ignorancia. Ver `evaluate`.
    """
    shape = _SHAPES.get(runtime, _SHAPES["kiro"])
    campos = {n: _campo(payload, shape[n])
              for n in ("tool", "path", "content", "command", "cwd")}
    if "patch" in shape:
        campos["patch"] = _campo(payload, shape["patch"])
    tool = campos["tool"][0]
    es_sobre = tool in _HERRAMIENTAS_SOBRE.get(runtime, ())
    es_lectura_req = tool in _LECTURA_RUTA_OBLIGATORIA.get(runtime, ())
    es_lectura_opt = tool in _LECTURA_RUTA_OPCIONAL.get(runtime, ())

    sobre = ""
    if es_sobre:
        sobre = (campos["patch"][0] if "patch" in campos and campos["patch"][0]
                 else campos["command"][0])
        rutas_sobre = _rutas_apply_patch(sobre)
        path_val = (rutas_sobre[:1] or [campos["path"][0]])[0]
        paths_val = rutas_sobre
        content_val = _contenido_apply_patch(sobre) or campos["content"][0]
        read_paths_val = None
    elif es_lectura_req:
        path_val = ""
        paths_val = []
        content_val = campos["content"][0]
        read_paths_val = [campos["path"][0]] if campos["path"][0] else []
    elif es_lectura_opt:
        path_val = ""
        paths_val = []
        content_val = campos["content"][0]
        read_paths_val = [campos["path"][0]] if campos["path"][0] else None
    else:
        path_val = campos["path"][0]
        paths_val = [campos["path"][0]] if campos["path"][0] else []
        content_val = campos["content"][0]
        read_paths_val = None

    fact = {
        **_native_identity(runtime, payload),
        "runtime": runtime,
        # `payload` sin una sola clave significa que el gancho no entregó carga: modo directo
        # (`--path`), invocación de prueba, o un runtime que no manda cuerpo. No es lo mismo que
        # una carga llena de la que no se reconoció nada.
        "carga_vacia": not payload,
        # Qué campos ESTABAN y no se pudieron leer. Ni un campo ausente ni uno legible entran
        # aquí: sólo los que traían algo inservible. `evaluate` los compone como una decisión
        # más, porque un hecho al que le falta el dato que decide no es un hecho inocuo.
        "campos_ilegibles": tuple(n for n, (_v, ileg) in campos.items() if ileg),
        # ¿Es una herramienta de ESCRITURA declarada para este runtime? Se resuelve aquí, con
        # el nombre ya extraído, para que `evaluate` pueda exigirle ruta. Sin esto, una `Write`
        # cuya ruta viaja en una clave que `_SHAPES` no lista sale `allow` sin que nadie mire:
        # los campos que conocemos están ausentes —no ilegibles— y ausente es legítimo.
        "escribe": tool in _ESCRITURA.get(runtime, ()),
        "ordena": tool in _ORDEN.get(runtime, ()),
        "contrato": shape.get("schema_version", ""),
        "es_sobre": es_sobre,
        "tool": tool,
        "path": path_val,
        "paths": paths_val,
        "content": content_val,
        "command": campos["command"][0],
        "cwd": campos["cwd"][0],
        # El sujeto. Ningún runtime lo trae en la carga del gancho, así que se lee del
        # entorno, que es donde `refuto chat` lo deja. Vacío significa «sesión sin rol
        # declarado», y entonces no hay capacidad que aplicar — no significa «sin límites»:
        # la política general sigue rigiendo igual que antes de que existiera esto.
        "role": os.environ.get("HARNESS_ROLE", ""),
        "structured_reply": shape["structured"],
    }
    if read_paths_val is not None:
        fact["read_paths"] = read_paths_val
    return fact


def _capacidades(rol: str) -> tuple:
    """Las capacidades del rol, o vacío si no se pueden determinar.

    `try` ancho a propósito: el diario no puede caerse porque el registro de roles no se lea. Un
    evento sin la lista es peor que uno con ella y mucho mejor que ninguno.
    """
    try:
        from core.capabilities import capacidades_de
        return capacidades_de(rol)
    except Exception:                                                   # noqa: BLE001
        return ()


def _secretos_de_lectura(policy: Policy, workspace: Path, rutas):
    """Evalúa el nombre original y su destino real, incluidos enlaces simbólicos."""
    from core.policy import _lecturas_secretas
    nombres = set()
    for ruta in rutas:
        nombres.add(ruta)
        p = Path(ruta).expanduser()
        if not p.is_absolute():
            p = workspace / p
        try:
            nombres.add(str(p.resolve()))
        except (OSError, RuntimeError, ValueError):
            # No resolver un enlace no concede permiso de lectura.
            return [(ruta, "ruta-no-resuelta")]
    return _lecturas_secretas(policy, workspace, nombres)


def evaluate(policy: Policy, workspace: Path, fact: dict):
    """Aplica la política al hecho normalizado.

    Las dos dimensiones se evalúan, no una U otra
    ----------------------------------------------
    Esto era `if command: … return` / `if path: … return`, dos ramas excluyentes. La
    consecuencia, medida el 2026-09-23 contra el guardián real con la misma política:

        Write  gates/base.py           →  deny   («gates/**»)
        Bash   echo x > gates/base.py  →  allow  ← `protected_paths` no se consultaba

    Una carga puede traer las dos cosas, y aunque no las traiga, una ORDEN tiene efectos
    sobre RUTAS. `decide_command` ya resuelve los efectos (`core.effects`); aquí sólo hay
    que dejar de cortar el flujo antes de tiempo y quedarse con la decisión más restrictiva.
    """
    from core.policy import Decision

    decisiones = []
    if "read_paths" in fact:
        rutas = fact["read_paths"]
        if not isinstance(rutas, list) or not rutas or any(
                not isinstance(r, str) or not r.strip() for r in rutas):
            decisiones.append((Decision(ASK, rule="lectura-sin-ruta",
                reason="la lectura no trae una ruta legible; debe resolverla una persona"),
                "read"))
        else:
            secretos = _secretos_de_lectura(policy, workspace, rutas)
            if secretos:
                ruta, patron = secretos[0]
                decisiones.append((Decision(ASK, rule="lectura-secreta",
                    reason=f"la lectura de {ruta} coincide con {patron}; requiere una persona"),
                    "read"))
            else:
                decisiones.append((Decision(ALLOW, reason="lectura de rutas sin credenciales detectadas"),
                                   "read"))
    # ── un sobre de `apply_patch` NO es una orden de consola ─────────────────────────
    #
    # Su `command` es el sobre entero: directivas y contenido del fichero. Analizarlo con la
    # gramática del shell no es conservador, es ruido — y el ruido cae en los dos sentidos.
    #
    # Medido el 2026-10-31 con el guardián vivo, sobre un fichero de pruebas de TypeScript que
    # levanta dos servidores HTTP en loopback:
    #
    #     const base = `http://127.0.0.1:${(trap.address()).port}`;
    #
    #     → ask  regla=programa-sin-resolver
    #       «el nombre del programa se construye en tiempo de ejecución
    #        («http://127.0.0.1:${(trap.address()).port»)»
    #     → y en Codex ese `ask` viaja como `deny`: el parche no se aplicó.
    #
    # El mismo evento registró `escrituras_probadas: ["=", "new", "resolve", "s.close",
    # "server.listen", "trap.listen", "{"]`. Son tokens de TypeScript tomados por nombres de
    # programa y por destinos de redirección, y cada uno se comparó contra las rutas protegidas.
    # Ninguno casó —por suerte, no por diseño—: un fichero fuente que contuviera la cadena
    # correcta habría producido un rechazo con un motivo falso.
    #
    # Lo que el sobre SÍ tiene se evalúa por su canal, que es el de escritura: sus rutas salen de
    # `_rutas_apply_patch` y sus líneas añadidas de `_contenido_apply_patch`, y las dos cosas
    # pasan por `decide_write` unas líneas más abajo — incluido `block_secret_content`, que en
    # este canal no veía nada hasta hoy.
    #
    # No se pierde ninguna comprobación: lo que se retira es un análisis que no era aplicable, no
    # un control. Si algún runtime enviara una orden de verdad junto al sobre, aparecería como
    # `command` de una herramienta que no es `apply_patch`.
    es_sobre = fact.get("es_sobre", fact.get("tool") == "apply_patch")
    if fact["command"] and not es_sobre:
        # `.get` y no `[...]`: `normalize` siempre pone `runtime`, pero `core/protocol.py`
        # construye el hecho a mano para responder `policy/decide` por MCP y no lo traía. Con
        # acceso directo eso era un `KeyError` que el servidor devolvía como «Internal server
        # error: 'runtime'». Vacío es el defecto ESTRICTO: una concesión que no nombre `"*"`
        # no cubre una consulta que no dice desde dónde viene.
        decisiones.append((decide_command(policy, fact["command"], workspace,
                                          runtime=fact.get("runtime", ""),
                                          cwd=fact.get("cwd") or ""), "command"))
    for _ruta_extra in fact.get("paths", [])[1:]:
        # Un sobre de `apply_patch` con varios ficheros: cada destino se evalúa por separado
        # y la composición se queda con el más restrictivo. Mirar sólo el primero dejaba
        # pasar un parche cuyo SEGUNDO fichero fuera una ruta protegida.
        decisiones.append((decide_write(policy, workspace, _ruta_extra, fact["content"]),
                           "policy/decision"))
    if fact["path"]:
        decisiones.append((decide_write(policy, workspace, fact["path"], fact["content"]),
                           "write"))
    # ── el SUJETO ────────────────────────────────────────────────────────────────────
    #
    # Se evalúa DESPUÉS de las rutas y las órdenes, y se compone con `max`, que es lo que hace
    # que una capacidad sólo pueda APRETAR por construcción y no por disciplina de quien la
    # escriba: nunca puede convertir un `deny` de la política general en un `allow`.
    #
    # Sin rol declarado no hay capacidad que aplicar, y eso NO significa «sin límites»: la
    # política general rige igual que antes de que esto existiera.
    if fact.get("role"):
        decisiones.append((_decidir_capacidad(policy, workspace, fact), "capability"))

    # ── campos que ESTABAN y no se pudieron leer ─────────────────────────────────────
    #
    # Se encola como una decisión más, y no como un retorno temprano, por el caso mixto: una
    # carga con `command` legible y `path` ilegible SÍ produce decisiones, y devolver la del
    # comando dejaría la ruta sin examinar exactamente igual que antes. Al componerse con
    # `max` la más restrictiva gana, y una ruta ilegible ya no se puede perder por el camino.
    #
    # `ASK` y no `DENY`, por el mismo criterio que `carga-no-reconocida`, del que esto es el
    # caso PARCIAL —allí no se reconoce nada; aquí se reconoce la herramienta y no el dato que
    # decide—: un `deny` ante el primer cambio de esquema de un runtime dejaría el espacio
    # inutilizable, y un espacio inutilizable se arregla desenganchando el gancho. Entonces se
    # deja de mirar el canal entero, que es peor que mirarlo y preguntar.
    # Una herramienta de ESCRITURA declarada, sin ruta que examinar. No entra por
    # `campos_ilegibles` porque los campos que conocemos están AUSENTES, no ilegibles: la ruta
    # viajaba en una clave que `_SHAPES` no lista. La pregunta que el guardián hacía era
    # «¿reconocí algún campo?» y la correcta es «¿reconocí los que ESTA herramienta necesita?».
    if fact.get("escribe") and not fact["path"] and not fact.get("campos_ilegibles"):
        decisiones.append((Decision(
            ASK, rule="escritura-sin-ruta",
            reason=f"«{fact['tool']}» es una herramienta de escritura de «{fact['runtime']}» y "
                   f"esta carga no trae ninguna ruta que `core.guard._SHAPES` sepa leer. Una "
                   f"escritura cuyo destino no se pudo examinar no es una llamada que no toca "
                   f"nada: aprobarla sería afirmar que es inocua sin haberla mirado. Causa "
                   f"habitual: el runtime mueve la ruta a un campo nuevo. Compruebe la forma "
                   f"real con `--runtime {fact['runtime']}` y actualice el mapeo; hasta "
                   f"entonces lo decide una persona."), "shape"))

    # La misma pregunta para el SHELL: una herramienta de orden declarada sin orden legible.
    # `ASK` por el criterio de arriba (y de `carga-no-reconocida`): en Codex viaja como `deny`.
    if fact.get("ordena") and not fact["command"] and not fact.get("campos_ilegibles"):
        decisiones.append((Decision(
            ASK, rule="orden-sin-comando",
            reason=f"«{fact['tool']}» es una herramienta de shell de «{fact['runtime']}» y esta "
                   f"carga no trae ninguna orden que `core.guard._SHAPES` sepa leer (contrato: "
                   f"{fact.get('contrato') or 'sin versión'}). Una orden que no se pudo examinar "
                   f"no es una orden inocua. Causa habitual: el runtime movió la orden a un "
                   f"campo nuevo; compruebe la forma real con `--runtime {fact['runtime']}` y "
                   f"actualice el mapeo. Hasta entonces lo decide una persona."), "shape"))

    if fact.get("campos_ilegibles"):
        cuales = ", ".join(fact["campos_ilegibles"])
        decisiones.append((Decision(
            ASK, rule="campo-ilegible",
            reason=f"la carga de «{fact['runtime']}» trae {cuales} con un valor que no es una "
                   f"ruta ni una orden legible, y la herramienta «{fact['tool'] or '?'}» sí se "
                   f"reconoció. No es una llamada que no toca nada: es una llamada cuyo "
                   f"objetivo no se pudo examinar, y aprobarla registraría un «allow» sobre un "
                   f"destino que nadie leyó. No se coacciona el valor a propósito: sacar la "
                   f"ruta de un `dict` o de una lista le daría a una representación ambigua los "
                   f"privilegios de la canónica. Compruebe la forma real con "
                   f"`--runtime {fact['runtime']}` y actualice `core.guard._SHAPES`; hasta "
                   f"entonces lo decide una persona."), "shape"))

    if not decisiones:
        # Sin ruta ni orden hay DOS situaciones distintas, y responderlas igual era un
        # fail-open estructural. Ver `normalize`, que mide el caso.
        #
        #   la carga se entendió y no toca nada   `Read`, `Grep`: se permite, y es correcto
        #   la carga NO se entendió               no es una aprobación, es una ignorancia
        #
        # Se distinguen por si se reconoció ALGÚN campo. Si el gancho trajo cuerpo y no se
        # reconoció ni el nombre de la herramienta, lo que hay delante no es una llamada
        # inocua: es una llamada que este guardián no sabe leer.
        #
        # `ask` y no `deny`, por el mismo criterio que el fallo de auditoría: el trabajo no se
        # pierde y lo decide quien puede arreglar el mapeo. Un `deny` ante el primer cambio de
        # esquema de un runtime dejaría el espacio inutilizable y se rodearía con `--no-verify`
        # o desenganchando el hook, y entonces no se mira el canal entero.
        if fact.get("carga_vacia", True) or any(
                fact.get(k) for k in ("tool", "path", "content", "command", "cwd")):
            return Decision(ALLOW,
                            reason="la carga del gancho no trae ruta ni orden que evaluar"), "none"
        return Decision(
            ASK, rule="carga-no-reconocida",
            reason=f"el gancho de «{fact['runtime']}» entregó una carga que este guardián no "
                   f"sabe leer: no se reconoció ni el nombre de la herramienta ni ruta, orden o "
                   f"directorio. Eso NO es una llamada que no toca nada — es una llamada que no "
                   f"se pudo examinar, y las dos se respondían igual. Causa habitual: el runtime "
                   f"cambió el esquema de su carga y `core.guard._SHAPES` se quedó atrás. "
                   f"Compruebe la forma real con `--runtime {fact['runtime']}` y actualice el "
                   f"mapeo; hasta entonces lo decide una persona."), "shape"
    # Gana la más restrictiva: la herramienta ejecuta TODO lo que la carga declara.
    peor, kind = max(decisiones, key=lambda d: _ORDEN_DECISION[d[0].outcome])
    return peor, kind


def _decidir_capacidad(policy: Policy, workspace: Path, fact: dict):
    """El veredicto de las capacidades del rol sobre este hecho.

    Reúne lo que el rol necesita saber —qué rutas toca el hecho y qué lecturas de credencial
    lleva— y se lo pasa a `core.capabilities`, que es donde vive la tabla. La separación importa:
    este módulo sabe traducir cargas de gancho y aquél sabe qué significa cada restricción.
    """
    from core.policy import Decision, _lecturas_secretas

    rutas: list = []
    lecturas: tuple = ()
    explicitas = fact.get("read_paths")
    if isinstance(explicitas, list) and explicitas and all(
            isinstance(r, str) and r.strip() for r in explicitas):
        lecturas = tuple(_secretos_de_lectura(policy, workspace, explicitas))
    if fact.get("path"):
        rutas.append(fact["path"])
    if fact.get("command"):
        try:
            from core.effects import efectos
            ef = efectos(fact["command"])
            rutas += sorted(ef.escrituras)
            lecturas += tuple(_lecturas_secretas(policy, workspace, ef.lecturas))
        except Exception:                                               # noqa: BLE001
            pass        # no poder derivar efectos no concede nada: sólo deja de añadir motivos

    from core.capabilities import decidir
    motivo, restriccion = decidir(policy, fact["role"], fact, rutas=rutas,
                                  lecturas_secretas=lecturas)
    if not motivo:
        return Decision(ALLOW, reason=f"ninguna capacidad de «{fact['role']}» lo impide")
    return Decision(DENY, rule=f"rol:{fact['role']}/{restriccion}",
                    reason=f"«{fact['role']}»: {motivo} Esta restricción la declara "
                           f"`roles/registry.json` y hasta el 2026-09-25 sólo se imprimía en el "
                           f"informe de sesión: ahora la aplica el guardián.")


def _digest_de(policy) -> str:
    """El digest efectivo de la política que acaba de decidir, o cadena vacía.

    `getattr` y no acceso directo: `Policy.default()` —la de fábrica, cuando el espacio no
    trae fichero— no pasa por `load` y no lleva identidad. Reventar aquí convertiría un
    espacio sin política en un guardián roto, que es peor que un evento sin digest.
    """
    ident = getattr(policy, "identidad_efectiva", None)
    return ident.efectivo if ident else ""


def digest_entrada(fact: dict) -> str:
    """Digest de la entrada, NO identidad de una invocación.

    Dos llamadas distintas pueden producir los mismos 16 hex. Los lectores deben
    preferir identidades nativas y declarar por separado la correlación por entrada.

    Se calcula sobre el hecho ya normalizado —herramienta, ruta, orden, contenido— y no sobre la
    carga cruda del gancho, porque `PreToolUse` y `PostToolUse` no traen la misma envoltura pero
    sí la misma `tool_input`. Sin esto, «cuánto tardó esta orden» sólo se podía estimar por
    proximidad en el tiempo, que con varias herramientas en vuelo es adivinar.
    """
    material = "\u0000".join(str(fact.get(k) or "") for k in
                             ("runtime", "tool", "path", "command", "content"))
    if "read_paths" in fact:
        material += "\u0000read_paths\u0000" + json.dumps(
            fact["read_paths"], ensure_ascii=True, separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()[:16]


def _emit_event(workspace: Path, fact: dict, decision, kind: str,
                digest: str = "", duration_ms: float | None = None,
                respuesta=None) -> str:
    """Toda decisión del guardián deja rastro. Un control sin rastro no se puede auditar.

    Si no se puede escribir el evento, el guardián NO se cae —bloquear una escritura legítima
    porque el diario está lleno sería peor que perder una línea— pero **tampoco se calla**.

    La primera versión imprimía a stderr y seguía. En una decisión `allow` con respuesta
    estructurada, stderr no llega a ninguna parte: una aprobación sin registrar quedaba idéntica
    a una registrada. Un rastro que se corta en silencio es peor que no tenerlo, porque nadie lo
    echa en falta. Ahora el fallo viaja **dentro de la propia decisión**.

    Devuelve un aviso para adjuntar a la respuesta, o cadena vacía.
    """
    try:
        from core.evidence import append_event
        append_event(workspace, {
            "kind": "policy/decision",
            "runtime": fact["runtime"],
            "tool": fact["tool"],
            "operation": kind,
            "target": fact["path"] or fact["command"] or (
                json.dumps(fact["read_paths"], ensure_ascii=True)
                if "read_paths" in fact else ""),
            "outcome": decision.outcome,
            "rule": decision.rule,
            "reason": decision.reason,
            # Con QUÉ contrato de admisión se leyó la carga (G3): sin esto, una decisión
            # tomada sobre una forma que el runtime ya había cambiado era indistinguible de
            # una tomada sobre la forma medida.
            "contrato": fact.get("contrato", ""),
            # G5: huella del destino de una escritura DENEGADA, para que `core.contradiccion`
            # pueda detectar después que ocurrió igual. Sólo en `deny` con ruta: no cuesta nada
            # en el camino feliz.
            **({"huella_objetivo": _huella_destino(workspace, fact)}
               if decision.outcome == DENY and fact.get("path") else {}),
            "euid": euid(),
            "sudo_user": os.environ.get("SUDO_USER", ""),
            # QUIÉN actuó. Sin esto el diario decía qué regla denegó y no a quién, así que
            # una auditoría no podía responder «¿qué hizo el revisor adversarial?». 174
            # decisiones registradas antes de esto y ninguna sabía el rol.
            "role": fact.get("role", ""),
            "role_capabilities": list(_capacidades(fact.get("role", ""))),
            # EN QUE SESION. `role` dice de que clase era el sujeto; sin esto no se puede
            # agrupar lo que hizo UNA sesion, ni casar sus decisiones con su `session/open` y
            # su `session/close`. Lo deja `core/session.py:1136` en el entorno, igual que el
            # rol, y vacio significa «sesion que no abrio el lanzador gobernado» — que es un
            # dato, no una ausencia: medido el 2026-10-04, las 37 136 decisiones del diario de
            # telhar no llevaban ninguna, asi que ningun analisis podia ir por sesion.
            "run_id": os.environ.get("HARNESS_RUN_ID", ""),
            "session_id": fact.get("session_id"),
            "tool_call_id": fact.get("tool_call_id"),
            "identity_status": fact.get("identity_status", "unavailable"),
            # QUÉ política decidió esto. Sin el digest, un evento dice qué regla denegó pero
            # no de qué política efectiva salió — y con herencia esa pregunta pasa de ociosa a
            # central: la regla pudo venir del cliente, y el cliente pudo cambiar después.
            # Vacío significa «no se pudo determinar», no «no hay»: las dos cosas se
            # distinguen porque la segunda no existe — toda política cargada lleva identidad.
            "policy_digest": digest,
            # Qué se pudo DEMOSTRAR del efecto de la orden, y qué no. Una orden opaca no
            # se deniega —denegar todo `python3` haría inusable la herramienta— pero deja
            # constancia de que hubo una ventana sin demostrar. Es lo que permite que la
            # atestación de `core.trust` distinga «el juez cambió y sé por qué» de «el juez
            # cambió y nadie declaró poder hacerlo». Ver FORMAL-MODEL §6.3.
            "opaco": bool(getattr(decision, "opaco", False)),
            # `opaco` se queda por compatibilidad —está en 2000+ eventos ya escritos— y deja
            # de ser el dato: `resolucion` dice CUÁL de los cinco estados fue, y `opaco` es su
            # proyección. Un diario que sólo guarda el booleano no puede distinguir después
            # «no se pudo derivar» de «se derivó algo que no era una ruta», que es justo la
            # distinción que R-01 costó.
            "resolucion": str(getattr(decision, "resolucion", "") or ""),
            "escrituras_probadas": list(getattr(decision, "escrituras", ()) or ()),
            #: Destinos vistos y no resueltos. Vacío en la inmensa mayoría de eventos.
            "destinos_sin_resolver": list(getattr(decision, "sin_resolver", ()) or ()),
            # SOBRE QUÉ OBJETO se decidió, no sólo sobre qué nombre. Sin esto el diario
            # registraba la ruta y la ruta es un nombre reapuntable: dos eventos sobre
            # «obra/salida.txt» podían ser sobre dos ficheros distintos y nada lo decía.
            # No impide la sustitución —refuto decide antes y ejecuta otro— pero es la
            # precondición para que alguien pueda detectarla después. Ver R-04.
            "objeto": dict(getattr(decision, "objeto", {}) or {}),
            # CUÁNTO COSTÓ decidir, en milisegundos. Hasta el 2026-09-28 ningún evento llevaba
            # duración: se sabía qué se decidió y cuándo, no cuánto costó, así que «el guardián
            # es lento» no era una afirmación comprobable. Mide desde que `main` empieza a
            # trabajar, **no** incluye el arranque del intérprete: esa parte se mide por fuera
            # (82 ms de extremo a extremo el 2026-09-28, 10 invocaciones) y distinguir las dos
            # es lo que separa «optimizar el código» de «hace falta no arrancar un proceso».
            "duration_ms": (round(duration_ms, 2) if duration_ms is not None else None),
            # QUÉ OPERACIÓN es, para poder casar esta decisión con su resultado posterior.
            "entrada_digest": digest_entrada(fact),
            # QUÉ SE DIJO, que no es lo mismo que qué se decidió. Hasta el 2026-10-31 el
            # diario sólo traía `outcome`, así que «decidí permitir» y «dije que permitía»
            # eran la misma casilla — y el defecto de Codex vivía justo en la diferencia:
            # se decidía `ask` y se emitía algo que ese runtime ejecuta. Con las dos
            # columnas, una auditoría puede preguntar si alguna decisión se dijo mal sin
            # tener que reproducir la corrida.
            #
            # `wire` vacío significa SILENCIO, que en Codex es la aprobación y en los
            # dialectos planos acompaña al código de salida. `null` significa «no se
            # determinó aquí» (el camino de Antigravity agrega varias decisiones en una
            # respuesta, así que por hecho no hay una sola).
            #
            # Se calcula ANTES de registrar, y eso lo hace exacto en vez de aproximado: si
            # el registro falla no se escribe ninguna línea, luego toda línea que EXISTE es
            # de una decisión cuyo aviso de auditoría estaba vacío — que es exactamente la
            # respuesta que `respuesta` trae.
            "wire": (None if respuesta is None else respuesta.wire),
            "wire_exit_code": (None if respuesta is None else respuesta.exit_code),
            # Por qué la decisión semántica no se pudo representar tal cual, si es el caso.
            # Un `ask` que viaja como `deny` porque el runtime no implementa `ask` no es un
            # `deny` de la política, y confundirlos falsearía cualquier recuento de bloqueos.
            "wire_degradada": (None if respuesta is None else respuesta.degradada),
        })
    except Exception as exc:                                            # noqa: BLE001
        aviso = (f"AUDITORÍA INTERRUMPIDA: esta decisión no se pudo registrar en "
                 f"{workspace}/.harness/evidence/ledger.jsonl ({type(exc).__name__}: {exc}). "
                 f"Causa habitual: el diario quedó en manos de root tras una sesión con sudo. "
                 f"Arréglelo con: sudo chown -R $USER .harness")
        print(f"harness-guard: {aviso}", file=sys.stderr)
        return aviso
    return ""


#: `kind` del evento que registra CÓMO acabó una operación que el guardián dejó pasar.
KIND_RESULTADO = "tool/result"

#: De dónde se saca el código de salida, por orden. Ningún runtime lo llama igual y ninguno lo
#: promete: por eso el resultado admite «no se pudo determinar» y no lo confunde con «fue bien».
_CLAVES_CODIGO = ("exit_code", "exitCode", "returncode", "returnCode", "code", "status", "exit")
_CLAVES_ERROR = ("is_error", "isError", "error", "errorMessage")


def resultado_de(payload: dict) -> dict:
    """Qué se puede AFIRMAR del desenlace de la herramienta, y qué no.

    `ok` es `True`, `False` o **`None`**, y el tercero no es un detalle: la carga de
    `PostToolUse` no promete un código de salida, así que en la mayoría de herramientas lo
    honesto es decir que no se sabe. Poner `True` porque no se vio un error sería exactamente
    la conversión que este programa existe para no hacer.
    """
    resp = payload.get("tool_response")
    out = {"ok": None, "exit_code": None, "error": "", "interrupted": False, "forma": ""}
    if resp is None and isinstance(payload.get("result"), dict):
        # OpenCode 2.x (`execute.after`) entrega `result: {output, metadata, content}` en vez de
        # `tool_response`; `metadata` o `output` traen `exit` cuando hubo shell.
        res = payload["result"]
        if isinstance(res.get("metadata"), dict):
            resp = res["metadata"]
        elif isinstance(res.get("output"), dict):
            resp = res["output"]
        else:
            resp = res
        out["forma"] = "result"
    if resp is None:
        out["forma"] = "sin tool_response"
        return out
    if isinstance(resp, str):
        out["forma"] = "texto"
        return out
    if isinstance(resp, list):
        # Varias herramientas devuelven una lista de bloques. Se busca el error en cualquiera.
        out["forma"] = "lista"
        resp = next((x for x in resp if isinstance(x, dict)), {})
        if not resp:
            return out
    if not isinstance(resp, dict):
        out["forma"] = type(resp).__name__
        return out
    # Sin el `or`, una respuesta que llegó como lista quedaba registrada como «objeto»: se
    # perdía en el diario la forma que la herramienta usó de verdad, que es lo que hace falta
    # para saber después por qué un desenlace no se pudo determinar.
    out["forma"] = out["forma"] or "objeto"
    for k in _CLAVES_CODIGO:
        v = resp.get(k)
        if isinstance(v, bool):
            continue
        if isinstance(v, int):
            out["exit_code"] = v
            out["ok"] = v == 0
            break
    for k in _CLAVES_ERROR:
        v = resp.get(k)
        if v is True:
            out["ok"] = False
            # El mensaje, por orden de utilidad para quien lea el diario dentro de un mes: el
            # que la herramienta redactó, lo que salió por stderr, y sólo si no hay ninguno, el
            # nombre de la bandera — que dice que falló y no dice nada más.
            out["error"] = out["error"] or str(
                resp.get("errorMessage") or (resp.get("error") if isinstance(resp.get("error"), str) else "")
                or (resp.get("stderr") if isinstance(resp.get("stderr"), str) else "") or k).strip()[:400]
        elif isinstance(v, str) and v.strip():
            out["ok"] = False
            out["error"] = v.strip()[:400]
    if resp.get("interrupted") is True:
        out["interrupted"] = True
        out["ok"] = False
        out["error"] = out["error"] or "la herramienta se interrumpió"
    # QUÉ CLAVES trajo la respuesta, no qué valores. Medido el 2026-09-29 sobre 86 resultados
    # reales: 82 quedaron en `ok=None` porque ninguna de las claves buscadas estaba, y el evento
    # no guardaba con qué averiguar cuáles sí. Los NOMBRES bastan para arreglarlo en la siguiente
    # tanda y no arrastran contenido: un `stdout` en el diario sería filtrar el trabajo entero.
    out["claves"] = sorted(str(k)[:40] for k in list(resp)[:16])
    err = resp.get("stderr")
    if not out["error"] and isinstance(err, str) and err.strip():
        # `stderr` con contenido NO significa fallo —hay programas que informan por ahí— así que
        # se guarda como contexto y **no** se toca `ok`. Confundir ruido con error inventaría
        # fallos que nadie tuvo.
        out["stderr"] = err.strip()[:400]
    return out


def _huella_destino(workspace: Path, fact: dict) -> dict:
    from core.contradiccion import huella
    p = Path(fact["path"])
    return huella(p if p.is_absolute() else Path(workspace) / p)


def _observar_contradicciones(workspace: Path) -> None:
    """Tras cada herramienta: ¿ocurrió algo que se denegó? Nunca rompe la sesión."""
    try:
        from core.contradiccion import COLA_BYTES, observar
        for c in observar(workspace, cola_bytes=COLA_BYTES):
            print(f"harness-guard: CONTRADICCIÓN — se denegó escribir {c['target']} y el "
                  f"destino cambió igual. Queda en el diario (efecto/contradiccion).",
                  file=sys.stderr)
    except Exception as exc:                                            # noqa: BLE001
        print(f"harness-guard: no se pudo observar contradicciones ({type(exc).__name__}).",
              file=sys.stderr)


def _main_post(opts, raw: str) -> int:
    """`--post`: registra CÓMO acabó una operación. No decide, no bloquea, siempre sale 0.

    El diario sabía qué se permitió y no si funcionó: un `allow` y una orden rota eran
    indistinguibles, y sin dos marcas de tiempo tampoco había forma de saber cuánto tardó nada.
    Conserva la identidad nativa cuando existe. El digest identifica contenido, no
    una llamada: el lector declara por separado identidad reportada y correlación
    por entrada. Ninguna de las dos demuestra por sí sola el efecto externo.

    Un fallo aquí nunca puede costarle el trabajo a nadie: esto corre DESPUÉS de que la
    herramienta haya actuado, así que bloquear no desharía nada y sí rompería la sesión.
    """
    try:
        payload = json.loads(raw) if raw.strip() else {}
        if not isinstance(payload, dict):
            payload = {}
    except json.JSONDecodeError:
        print("harness-guard: la carga de PostToolUse no es JSON; no se registra el resultado.",
              file=sys.stderr)
        return 0
    fact = normalize(opts.runtime, payload)
    workspace = Path(opts.workspace or fact["cwd"] or os.getcwd()).resolve()
    res = resultado_de(payload)
    try:
        from core.evidence import append_event
        append_event(workspace, {
            "kind": KIND_RESULTADO,
            "runtime": fact["runtime"],
            "tool": fact["tool"],
            "run_id": os.environ.get("HARNESS_RUN_ID", ""),
            "session_id": fact.get("session_id"),
            "tool_call_id": fact.get("tool_call_id"),
            "identity_status": fact.get("identity_status", "unavailable"),
            "entrada_digest": digest_entrada(fact),
            "ok": res["ok"],
            "exit_code": res["exit_code"],
            "error": res["error"],
            "interrupted": res["interrupted"],
            "respuesta": res["forma"],
            "claves": res.get("claves", []),
            "stderr": res.get("stderr", ""),
        })
    except Exception as exc:                                            # noqa: BLE001
        print(f"harness-guard: no se pudo registrar el resultado ({type(exc).__name__}: {exc}).",
              file=sys.stderr)
    _observar_contradicciones(workspace)
    return 0


def main(argv: list | None = None) -> int:
    # El reloj arranca aquí, antes de nada: lo que se mide es lo que el guardián tarda en
    # decidir. El arranque del intérprete queda fuera a propósito y se mide por separado.
    t0 = time.monotonic()
    # Lo PRIMERO, antes de que nada pueda imprimir: la decisión viaja por stdout y los motivos
    # por stderr. En una consola cp1252, un solo carácter del propio mensaje derriba el proceso
    # antes de emitir el JSON, y un gancho que no emite nada no es un gancho que permite: es un
    # gancho que el runtime interpreta como le parece.
    force_utf8_io()

    # `harness-guard` y no `refuto-guard`: es el nombre con el que este programa aparece EN LOS
    # GANCHOS ya instalados (`core.wire.MARK`) y en los mensajes que el runtime muestra cuando
    # bloquea. Es parte del formato de datos compartido con los espacios existentes, igual que
    # `.harness/` y `HARNESS_*`, no del nombre comercial del producto.
    parser = argparse.ArgumentParser(prog="harness-guard", add_help=True)
    parser.add_argument("--runtime", default="kiro", choices=sorted(set(_SHAPES) | {"antigravity"}))
    parser.add_argument("--stdin", action="store_true",
                        help="lee la carga del gancho por la entrada estándar")
    parser.add_argument("--workspace", default="")
    parser.add_argument("--path", default="", help="modo directo, para pruebas")
    parser.add_argument("--content", default="")
    parser.add_argument("--command", default="")
    parser.add_argument("--post", action="store_true",
                        help="registra el RESULTADO de una operación ya ejecutada (PostToolUse). "
                             "No decide y no bloquea: sale 0 siempre.")
    opts = parser.parse_args(argv)

    raw = ""
    if opts.stdin and not sys.stdin.isatty():
        raw = sys.stdin.read()
    if opts.post:
        if opts.runtime == "antigravity":
            return _main_post_antigravity(opts, raw)
        return _main_post(opts, raw)
    payload: dict = {}
    if opts.runtime == "antigravity":
        return _main_antigravity(opts, raw)
    if raw.strip():
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            # Una carga que no es JSON no se puede evaluar. NO se deja pasar: un guardián que
            # aprueba lo que no entiende no es un guardián.
            print("harness-guard: la carga del gancho no es JSON válido; se bloquea por "
                  "principio de precaución.", file=sys.stderr)
            return 2
        if not isinstance(payload, dict):
            # JSON válido que no es un objeto: una lista, un número, una cadena. `_dig` devuelve
            # `None` para todo y el hecho salía vacío, es decir `allow`. `_main_antigravity` ya
            # rechazaba esta forma —«carga de gancho con forma desconocida»— y los otros cuatro
            # dialectos no: el mismo principio aplicado en un sitio y no en el resto.
            print(f"harness-guard: la carga del gancho es JSON válido pero no es un objeto "
                  f"({type(payload).__name__}); no hay nada que examinar y no se aprueba lo que "
                  f"no se entiende.", file=sys.stderr)
            return 2

    fact = normalize(opts.runtime, payload)
    if opts.path:
        fact["path"] = opts.path
    if opts.content:
        fact["content"] = opts.content
    if opts.command:
        fact["command"] = opts.command

    workspace = Path(opts.workspace or fact["cwd"] or os.getcwd()).resolve()
    policy_file = workspace / ".harness" / "policy.json"
    try:
        policy = Policy.load(policy_file) if policy_file.is_file() else Policy.default()
    except PoliticaIlegible as exc:
        # BLOCKED no aprueba. Un guardián que no entiende su política está en el mismo estado
        # que un guardián que no se encuentra: no puede afirmar nada, luego no deja pasar.
        policy = None
        decision = Decision(DENY, f"política ilegible en {policy_file}: {exc}")

    if policy is None:
        _emit_event(workspace, fact, decision, "policy/illegible",
                    duration_ms=(time.monotonic() - t0) * 1000)
        # Mismo traductor que el camino normal. Antes este bloque serializaba el sobre a
        # mano, así que una corrección del dialecto arreglaba una rama y dejaba la otra:
        # dos sitios que dicen lo mismo acaban diciendo cosas distintas.
        respuesta = dialect.responder(fact["runtime"], decision.outcome, decision.reason)
        if respuesta.stderr:
            print(respuesta.stderr, file=sys.stderr)
        if respuesta.stdout:
            print(respuesta.stdout)
        return respuesta.exit_code

    decision, kind = evaluate(policy, workspace, fact)
    # La respuesta que se emitirá SI el registro sale bien. Se calcula antes para que el
    # diario pueda guardar qué se dijo, no sólo qué se decidió; si el registro falla no se
    # escribe línea alguna, así que toda línea del diario corresponde a esta respuesta.
    prevista = dialect.responder(fact["runtime"], decision.outcome, decision.reason)
    aviso = _emit_event(workspace, fact, decision, kind, _digest_de(policy),
                        duration_ms=(time.monotonic() - t0) * 1000, respuesta=prevista)

    # Si esto corre como root bajo sudo, se devuelve `.harness/` a quien invocó. Sin ello, una
    # sola sesión con sudo deja a la persona sin poder escribir su propio rastro.
    try:
        from core.launcher import restore_ownership
        restore_ownership(workspace)
    except Exception:                                                   # noqa: BLE001
        pass

    # Decidir y decirlo son dos responsabilidades, y mezclarlas ya costó un fallo abierto:
    # la traducción del dialecto de Codex corría ANTES que la escalada por auditoría
    # interrumpida, así que `allow` con el diario roto acababa en `ask` — que en Codex
    # ejecuta. `core.dialect` recibe la decisión semántica y el aviso JUNTOS y decide el
    # orden una sola vez, para todos los runtimes.
    respuesta = dialect.responder(fact["runtime"], decision.outcome,
                                  decision.reason, aviso)
    if respuesta.stderr:
        print(respuesta.stderr, file=sys.stderr)
    if respuesta.stdout:
        print(respuesta.stdout)
    # Éxito silencioso: un guardián que habla cuando todo va bien se aprende a ignorar. En
    # Codex, además, es la ÚNICA forma de aprobar que su protocolo entiende.
    return respuesta.exit_code


_ORDEN_DECISION = {ALLOW: 0, ASK: 1, DENY: 2}


def _main_post_antigravity(opts, raw: str) -> int:
    """PostToolUse de Antigravity: registra el resultado y responde `{}`, siempre con salida 0.

    Sin esta rama la carga —que trae `toolCall`— entraba por `_main_post` con la forma de otro
    runtime y no se leían ni la herramienta ni el `id`.
    """
    from core import antigravity as ag

    try:
        payload = json.loads(raw) if raw.strip() else {}
        if not isinstance(payload, dict):
            payload = {}
    except json.JSONDecodeError:
        print("harness-guard: la carga de PostToolUse no es JSON; no se registra.", file=sys.stderr)
        print("{}")
        return 0
    workspace = Path(opts.workspace or ag.espacio(payload) or os.getcwd()).resolve()
    res = ag.resultado_post(payload)
    try:
        from core.evidence import append_event
        append_event(workspace, {
            "kind": KIND_RESULTADO, "runtime": "antigravity", "tool": res["tool"],
            "run_id": os.environ.get("HARNESS_RUN_ID", ""),
            "session_id": res["session_id"], "tool_call_id": res["tool_call_id"],
            "identity_status": "reported" if res["tool_call_id"] else "unavailable",
            "ok": res["ok"], "exit_code": None, "error": res["error"], "interrupted": False,
            "respuesta": "antigravity/PostToolUse",
        })
    except Exception as exc:                                            # noqa: BLE001
        print(f"harness-guard: no se pudo registrar el resultado ({type(exc).__name__}: {exc}).",
              file=sys.stderr)
    print("{}")
    return 0


def _main_antigravity(opts, raw: str) -> int:
    """Antigravity: la decisión SIEMPRE viaja en stdout, con salida 0.

    Su documentación no dice qué hace con un gancho que sale con código distinto de cero; un
    guardián no puede apoyar un bloqueo en un comportamiento no documentado. Por eso aquí no
    hay `return 2`: hay un `deny` explícito.
    """
    from core import antigravity as ag

    t0 = time.monotonic()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        print(ag.responder("deny", "harness-guard: la carga del gancho no es JSON válido; "
                                   "se bloquea por principio de precaución."))
        return 0
    if not isinstance(payload, dict):
        print(ag.responder("deny", "harness-guard: carga de gancho con forma desconocida."))
        return 0

    workspace = Path(opts.workspace or ag.espacio(payload) or os.getcwd()).resolve()
    if ag.es_pre_invocacion(payload):
        print(ag.pre_invocacion(workspace, payload))
        return 0

    ag.registrar_sesion(workspace, "antigravity", str(payload.get("conversationId") or ""))
    herramienta, facts = ag.hechos(payload)
    if not facts:
        print(ag.responder("allow", f"{herramienta or 'herramienta'}: nada que refuto "
                                    f"deba decidir (lectura o sin ruta ni orden)"))
        return 0

    policy_file = workspace / ".harness" / "policy.json"
    try:
        policy = Policy.load(policy_file) if policy_file.is_file() else Policy.default()
    except PoliticaIlegible as exc:
        decision = Decision(DENY, f"política ilegible en {policy_file}: {exc}")
        _emit_event(workspace, facts[0], decision, "policy/illegible",
                    duration_ms=(time.monotonic() - t0) * 1000)
        print(ag.responder("deny", decision.reason))
        return 0

    peor, motivos, avisos = ALLOW, [], []
    for fact in facts:
        decision, kind = evaluate(policy, workspace, fact)
        aviso = _emit_event(workspace, fact, decision, kind, _digest_de(policy),
                            duration_ms=(time.monotonic() - t0) * 1000)
        if aviso:
            avisos.append(aviso)
        if _ORDEN_DECISION[decision.outcome] > _ORDEN_DECISION[peor]:
            peor = decision.outcome
        if decision.outcome != ALLOW:
            motivos.append(f"{fact['path'] or fact['command']}: {decision.reason}")
    try:
        from core.launcher import restore_ownership
        restore_ownership(workspace)
    except Exception:                                                   # noqa: BLE001
        pass

    nombre = {ALLOW: "allow", DENY: "deny", ASK: "ask"}[peor]
    motivo = "; ".join(motivos) or "política de refuto"
    if avisos:
        # Un fallo de auditoría no es «todo bien»: con decisión allow se convierte en ask.
        motivo += "\n\n⚠ " + " ".join(avisos)
        if nombre == "allow":
            nombre = "ask"
    print(ag.responder(nombre, f"harness-guard: {motivo}"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
