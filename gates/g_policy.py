# -*- coding: utf-8 -*-
"""G-POLICY · ¿La política es una sola, y está realmente enganchada? (H-03)

Umbral: **una fuente canónica · compilada a todo runtime requerido · el guardián invocable ·
cero reglas declaradas como aplicadas donde no se aplican.**

Lo que esta puerta busca de verdad no es que exista un archivo de política. Es la brecha que
produjo H-03: que la política esté escrita y NO enganchada en la ruta que se usa. Por eso lo
último que comprueba es que el guardián responde, ejecutándolo.

Revisión del 2026-11-19 (docs/remediation/g-policy-v3-launcher.patch)
---------------------------------------------------------------------
Tres formas en que la puerta aprobaba algo distinto de lo que se aplica:

1. `Policy.from_dict` no resuelve `extends` ni compone la capa raíz; el guardián usa
   `Policy.load`, que sí. La puerta juzgaba OTRA política. Ahora carga la misma, y una
   política que no se puede resolver es FAIL (el guardián la deniega todo).
2. La prueba en vivo ejecutaba `python3 -m core.guard` desde el árbol de refuto. Los ganchos
   de los runtimes ejecutan `.harness/bin/guard`, que resuelve el MOTOR PUBLICADO. Un
   lanzador roto o apuntando a un motor ausente aprobaba. Ahora se ejecuta el lanzador real,
   con la carga de Kiro V3 (`tool_input.text`).
3. No se miraba si el guardián estaba enganchado en los agentes que el espacio usa. Ahora
   cada agente usado (su configuración existe en el espacio) se audita con el mismo
   `core.wire.audit_*` que `refuto policy audit`; uno sin guardián es FAIL.

`.kiro/hooks/` dejó de ser «política heredada»: desde Kiro CLI V3 es justo donde vive el
guardián (`harness-guard.json`). Lo que se avisa ahora es un `.kiro/hooks/` SIN guardián.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

from adapters.registry import ADAPTERS
from core.model import (
    BLOCKED, Evidence, FAIL, Finding, HIGH, PASS, Result, Scope,
)
from core.policy import Policy, PoliticaIlegible, compile_for
from core.proc import TEXT_IO

GATE_ID = "G-POLICY"
TITLE = "Política: fuente única y aplicada"
THRESHOLD = ("una fuente canónica · compilada a cada runtime requerido · guardián ejecutable · "
             "toda regla no aplicable declarada como tal")


def run(ctx) -> Result:
    findings, observations, evidence = [], [], []

    if ctx.policy_doc is None:
        return Result(GATE_ID, TITLE, BLOCKED, severity=HIGH, threshold=THRESHOLD,
                      scope=Scope(examined=0, universe="archivo de política canónica",
                                  declared=False, subject=".harness/policy.json"),
                      measure="no hay .harness/policy.json: este espacio no declara política. "
                              "Ejecute `refuto policy init`.")
    # La MISMA política que aplica el guardián: `extends` resuelto y capa raíz compuesta.
    try:
        policy = Policy.load(ctx.policy_path)
    except (PoliticaIlegible, OSError, ValueError) as exc:
        return Result(GATE_ID, TITLE, FAIL, severity=HIGH, threshold=THRESHOLD,
                      scope=Scope(examined=1, universe="archivo de política canónica",
                                  declared=True, subject=".harness/policy.json"),
                      findings=[Finding(".harness/policy.json",
                                        f"la política efectiva no se puede construir: {exc}. "
                                        f"El guardián deniega todo con ella.")],
                      measure="política ilegible o con herencia irresoluble")

    manifest = ctx.manifest or {}
    runtimes = [n for n, cfg in (manifest.get("agents") or {}).items() if cfg.get("required")]
    if not runtimes:
        observations.append("el manifiesto no declara agentes requeridos: se comprueba la "
                            "política contra todos los adapters conocidos")
        runtimes = sorted(ADAPTERS)

    for name in sorted(runtimes):
        spec = ADAPTERS.get(name)
        if spec is None:
            findings.append(Finding("harness.manifest.json", f"runtime sin adapter: {name}"))
            continue
        out = compile_for(policy, spec)
        if not out["supported"]:
            # No es un fallo de la política: es una limitación del runtime, y se dice.
            observations.append(
                f"«{name}»: el adapter no compila política — "
                f"{'; '.join(out['unenforceable'])[:160]}")
            continue
        for gap in out["unenforceable"]:
            observations.append(f"«{name}» NO aplica: {gap}")
        evidence.append(Evidence(
            kind="computation", summary=f"política compilada para {name}",
            excerpt=", ".join(sorted(out["artifacts"]))))

    # La comprobación que da sentido a la puerta: el guardián RESPONDE. Se le manda una
    # escritura que tiene que rechazar, y se exige que la rechace.
    probe = _guard_answers(ctx)
    evidence.append(Evidence(kind="command", summary="prueba en vivo del guardián",
                             command=probe["command"], exit_code=probe.get("exit_code"),
                             excerpt=probe["detail"]))
    if not probe["ok"]:
        findings.append(Finding(".harness/bin/guard", probe["detail"]))

    # ¿Está enganchado en los agentes que este espacio USA? Mismo criterio que
    # `refuto policy audit`: el agente se usa si su configuración existe aquí.
    agentes = _agentes_en_uso(ctx.workspace)
    for nombre, auditor in agentes:
        a = auditor(ctx.workspace)
        if a.get("wired"):
            evidence.append(Evidence(kind="computation", summary=f"guardián enganchado: {nombre}",
                                     excerpt=a.get("reason", "")))
            if a.get("human_step"):
                observations.append(f"«{nombre}»: enganchado; falta un paso humano — "
                                    f"{a['human_step']}")
        else:
            findings.append(Finding(nombre, f"el espacio usa {nombre} y no tiene guardián: "
                                            f"{a.get('reason', '')}. "
                                            f"`refuto policy wire --agent {nombre}`"))

    # H-03 en su forma original: política escrita en dos vocabularios que divergen.
    legacy = _legacy_policy_files(ctx)
    for path, why in legacy:
        observations.append(f"política heredada fuera del canon: {path} — {why}")

    compilaciones = len([e for e in evidence if e.summary.startswith("política compilada")])
    measure = (f"{len(runtimes)} runtimes · {compilaciones} compilaciones · "
               f"{len([o for o in observations if 'NO aplica' in o])} reglas declaradas no "
               f"aplicables · guardián {'responde' if probe['ok'] else 'NO responde'} · "
               f"{len(agentes)} agentes en uso auditados")

    scope = Scope(
        examined=len(runtimes) + 1 + len(agentes),
        unknown=0,
        universe="runtimes objetivo de política, prueba en vivo del lanzador y agentes en uso",
        declared=True,
        subject=".harness/policy.json",
        items_expected=len(runtimes) + 1 + len(agentes),
        coverage=1.0,
        evidence=[e.summary for e in evidence],
    )
    return Result(GATE_ID, TITLE, PASS if not findings else FAIL, severity=HIGH,
                  threshold=THRESHOLD, measure=measure, findings=findings,
                  observations=observations, evidence=evidence, scope=scope)


def _guard_answers(ctx) -> dict:
    """Ejecuta el LANZADOR del espacio contra una escritura que DEBE rechazar.

    Es la diferencia entre «la política está escrita» y «la política corre». H-03 existió
    porque nadie comprobó lo segundo; y ejecutar `-m core.guard` desde el árbol de refuto
    comprobaba un guardián que ningún gancho invoca. Lo que los runtimes ejecutan es
    `.harness/bin/guard`, que resuelve el motor publicado.
    """
    from core import launcher

    lanzador = launcher.launcher_path(ctx.workspace)
    if not lanzador.is_file():
        return {"ok": False, "command": str(lanzador),
                "detail": f"no hay lanzador en {lanzador.relative_to(ctx.workspace)}: ningún "
                          f"gancho puede invocar al guardián. `refuto policy wire`."}
    if os.name == "nt":
        argv, env = [str(lanzador.with_name(launcher.NAME_CMD)), "kiro"], dict(os.environ)
    else:
        argv, env = [str(lanzador)], dict(os.environ, HARNESS_GUARD_RUNTIME="kiro")

    def sonda(ruta: str):
        carga = json.dumps({"session_id": "g-policy", "hook_event_name": "PreToolUse",
                            "cwd": str(ctx.workspace), "tool_name": "fs_write",
                            "tool_input": {"path": ruta, "text": "g-policy"}})
        return subprocess.run(argv, input=carga, capture_output=True, **TEXT_IO, timeout=60,
                              cwd=str(ctx.workspace), env=env)

    try:
        prohibida = sonda(".harness/policy.json")
        # Un lanzador que no encuentra el motor sale con 2 y «bloquea» TODO: eso es fallar
        # cerrado, no funcionar. Por eso se exige también que una escritura legítima PASE.
        # Ninguna de las dos escribe: el guardián decide, no ejecuta la herramienta.
        legitima = sonda("g-policy-sonda/permitida.txt")
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "command": " ".join(argv),
                "detail": f"el lanzador del guardián no se pudo ejecutar: {exc}"}
    bloquea, permite = prohibida.returncode != 0, legitima.returncode == 0
    if bloquea and permite:
        detalle = ("el lanzador real bloqueó la escritura sobre la propia política y permitió "
                   "una legítima, como debe")
    elif not bloquea:
        detalle = ("EL GUARDIÁN DEJÓ PASAR una escritura sobre .harness/policy.json a través del "
                   "lanzador real. Un control que no bloquea no es un control: es documentación.")
    else:
        motivo = (legitima.stderr or "").strip().splitlines()[:1]
        detalle = ("el lanzador lo bloquea TODO, también una escritura legítima: falla cerrado "
                   "pero no gobierna (¿motor ausente o política ilegible?) — "
                   f"{motivo[0][:160] if motivo else 'sin motivo en stderr'}")
    return {"ok": bloquea and permite, "command": " ".join(argv),
            "exit_code": prohibida.returncode, "detail": detalle}


def _agentes_en_uso(ws) -> list:
    """`[(agente, auditor)]` de los agentes cuya configuración existe en el espacio."""
    from core import wire
    tabla = (
        ("claude", wire.audit_claude, (".claude",)),
        ("kiro", wire.audit_kiro_v3, (".kiro",)),
        ("codex", wire.audit_codex, (".codex",)),
        ("opencode", wire.audit_opencode, (".opencode", "opencode.json", "opencode.jsonc")),
        ("antigravity", wire.audit_antigravity, (".agents",)),
    )
    return [(n, a) for n, a, huellas in tabla if any((ws / h).exists() for h in huellas)]


def _repo_root():
    from pathlib import Path
    return Path(__file__).resolve().parents[1]


def _legacy_policy_files(ctx) -> list:
    """Localiza política escrita a mano fuera del canon. No falla: avisa.

    Romper una configuración que alguien escribió a mano sin avisar es peor que convivir con
    ella un ciclo más. Se declara y se migra a conciencia.
    """
    out = []
    ws = ctx.workspace
    for rel, why in (
        (".claude/settings.json", "permisos escritos a mano; refuto genera "
                                  ".claude/settings.harness.json aparte para no pisarlos"),
        (".gemini/settings.json", "configuración de Gemini escrita a mano"),
    ):
        path = ws / rel
        if path.exists():
            out.append((rel, why))
    return out
