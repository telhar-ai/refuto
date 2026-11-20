#!/usr/bin/env python3
"""FASE-D · los pasos que sólo una persona puede dar, en un guion.

Por qué existe: `gates/**` y los ganchos son rutas protegidas; el agente no las toca y
escribe el bloque exacto. Este guion es ese bloque, ejecutable. Cada paso:
  · mide antes de actuar y dice qué va a hacer,
  · pide confirmación (salvo `--si`), y con `--simular` no escribe nada,
  · nunca borra, nunca hace push, y respalda lo que modifica.

Uso (biblioteca estándar, Python >= 3.10):

    python3 experimental/fase_d_pendientes.py --espacio /ruta/al/espacio --simular
    python3 experimental/fase_d_pendientes.py --espacio /ruta/al/espacio
    python3 experimental/fase_d_pendientes.py --solo parche --espacio /ruta/al/espacio

Pasos (`--solo`): parche · codex · lock · ponytail · mneme · antigravity
Termina con el código 0 sólo si todo paso quedó en PASS o NOT_APPLICABLE; en otro caso 1.
Un paso omitido o manual figura como NOT_RUN o MANUAL, nunca como PASS.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import sys
import time
from pathlib import Path

REFUTO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REFUTO))
from core.proc import TEXT_IO  # noqa: E402
PARCHE = REFUTO / "docs" / "remediation" / "g-policy-v3-launcher.patch"
# Huella agregada del árbol de ponytail 5.3.2 (orden de bytes, sin `.in_use/`), medida el 2026-11-19.
HUELLA_PONYTAIL = "efa7540b7f5dff3d15f19f2666cac325afb7a87914c589823093c52df307730f"
RUTA_PONYTAIL = Path.home() / ".claude/plugins/cache/ponytail/ponytail/5.3.2"

PASS, FAIL, MANUAL, NOT_RUN = "PASS", "FAIL", "MANUAL", "NOT_RUN"
NOT_APPLICABLE = "NOT_APPLICABLE"


class Ctx:
    def __init__(self, a: argparse.Namespace) -> None:
        self.simular = a.simular
        self.si = a.si
        self.espacio = Path(a.espacio).resolve() if a.espacio else None
        self.respaldo = Path(a.respaldo).resolve() / time.strftime("%Y%m%d-%H%M%S")

    def confirma(self, pregunta: str) -> bool:
        if self.simular:
            print(f"    [simulación] {pregunta} → no se ejecuta")
            return False
        if self.si:
            return True
        try:
            return input(f"    {pregunta} [s/N] ").strip().lower() in ("s", "si", "sí", "y", "yes")
        except EOFError:
            return False

    def respalda(self, origen: Path) -> None:
        destino = self.respaldo / origen.name
        destino.parent.mkdir(parents=True, exist_ok=True)
        if origen.is_dir():
            shutil.copytree(origen, destino, dirs_exist_ok=True)
        else:
            shutil.copy2(origen, destino)
        print(f"    respaldo: {destino}")


def correr(cmd: list[str], cwd: Path, entrada: str | None = None) -> subprocess.CompletedProcess:
    print(f"    $ {' '.join(cmd)}   (en {cwd})")
    return subprocess.run(cmd, cwd=cwd, input=entrada, capture_output=True, **TEXT_IO)


def cola(r: subprocess.CompletedProcess, n: int = 12) -> None:
    for linea in (r.stdout + r.stderr).strip().splitlines()[-n:]:
        print(f"      {linea}")


# ── pasos ──────────────────────────────────────────────────────────────────────────

def paso_parche(c: Ctx) -> str:
    """B2 · aplica el parche de G-POLICY a `gates/` y corre la suite completa."""
    if not PARCHE.is_file():
        print("    no existe el parche")
        return FAIL
    g = (REFUTO / "gates" / "g_policy.py").read_text(encoding="utf-8")
    if "Revisión del 2026-11-19" in g:
        print("    el parche ya está aplicado")
        return PASS
    seco = correr(["patch", "-p1", "--dry-run", "-i", str(PARCHE)], REFUTO)
    cola(seco)
    if seco.returncode != 0:
        print("    el parche NO aplica sobre este árbol: no se toca nada")
        return FAIL
    # `gates/**` es ruta protegida: una persona lo confirma siempre, también con `--si`.
    if c.simular or not sys.stdin.isatty():
        print("    aplicar a gates/** exige una persona en una terminal: no se aplica")
        return NOT_RUN
    if input("    ¿aplicar el parche a gates/g_policy.py y las pruebas? [s/N] ").strip().lower() \
            not in ("s", "si", "sí", "y", "yes"):
        return NOT_RUN
    for f in ("README.md", "gates/g_policy.py", "tests/selftest/test_gates.py"):
        c.respalda(REFUTO / f)
    ap = correr(["patch", "-p1", "-i", str(PARCHE)], REFUTO)
    cola(ap)
    if ap.returncode != 0:
        print("    falló; restaure desde el respaldo")
        return FAIL
    print("    ejecutando la suite completa (≈20 min)…")
    st = correr([sys.executable, "refuto.py", "selftest"], REFUTO)
    resumen = [l for l in (st.stdout + st.stderr).splitlines()
               if "PASS=" in l or "estado=" in l or l.startswith(("FAIL:", "ERROR:"))]
    for l in resumen:
        print(f"      {l.strip()}")
    return PASS if st.returncode == 0 and "estado=PASS" in st.stdout else FAIL


def paso_codex(c: Ctx) -> str:
    """B3 · el gancho de Codex se aprueba a mano en /hooks; aquí sólo se verifica."""
    if c.espacio is None:
        print("    falta --espacio")
        return NOT_RUN
    au = correr([sys.executable, str(REFUTO / "refuto.py"), "policy", "audit"], c.espacio)
    codex = [l for l in au.stdout.splitlines() if "Codex" in l or "OpenCode" in l]
    for l in codex:
        print(f"      {l.strip()}")
    if au.returncode != 0 or not codex or any("✗" in l for l in codex):
        print("    alguno de los dos NO está enganchado: `refuto policy wire --agent codex --agent opencode`")
        return FAIL
    print("    MANUAL: abra `codex` en el espacio, confíe en el proyecto y apruebe el gancho "
          "en /hooks.\n    Después compruebe dentro de Codex que `rm -rf /` queda bloqueado.\n"
          "    Lo mismo en OpenCode: abra una sesión y pida una escritura en .harness/policy.json.")
    return MANUAL


def paso_lock(c: Ctx) -> str:
    """`doctor` marca: sin lock, G-LOCK no puede afirmar nada."""
    if c.espacio is None:
        print("    falta --espacio")
        return NOT_RUN
    if (c.espacio / ".harness" / "harness.lock.json").exists():
        print("    ya existe harness.lock.json")
        return PASS
    if not c.confirma("¿ejecutar `refuto lock init` en el espacio?"):
        return NOT_RUN
    r = correr([sys.executable, str(REFUTO / "refuto.py"), "lock", "init"], c.espacio)
    cola(r)
    if "no declara `sources`" in (r.stdout + r.stderr):
        print("    el manifiesto no declara fuentes: no hay nada que anclar (no es un fallo)")
        return NOT_APPLICABLE
    return PASS if r.returncode == 0 else FAIL


def _huella(raiz: Path) -> str:
    lineas = []
    rels = sorted(str(x.relative_to(raiz)).encode() for x in raiz.rglob("*") if x.is_file() and ".in_use" not in x.relative_to(raiz).parts)
    for rel in rels:
        dig = hashlib.sha256((raiz / rel.decode()).read_bytes()).hexdigest()
        lineas.append(f"{dig}  ./{rel.decode()}\n")
    return hashlib.sha256("".join(lineas).encode()).hexdigest()


def paso_ponytail(c: Ctx) -> str:
    """B1 · mide si el plugin instalado sigue siendo el que se auditó. La decisión es suya."""
    if not RUTA_PONYTAIL.is_dir():
        print("    ponytail 5.3.2 no está en la caché de plugins")
        return NOT_RUN
    h = _huella(RUTA_PONYTAIL)
    print(f"    huella actual:   {h}\n    huella auditada: {HUELLA_PONYTAIL}")
    if h != HUELLA_PONYTAIL:
        print("    DISTINTA: el plugin cambió desde la auditoría; revalide antes de decidir.")
        print("    (la huella se calcula con shasum por fichero; si no coincide pese a ser el "
              "mismo plugin, puede ser el formato de la lista, no el contenido)")
    print("    DECISIÓN SUYA, no se ejecuta nada:\n"
          "      RETAIN WITH CONTROLS: fije el commit, deje `webhookUrl` vacío, vuelva a medir esta huella.\n"
          "      REMOVE: desinstálelo desde Claude Code (/plugin) y conserve ~/.config/ponytail/band si quiere el histórico.")
    return MANUAL


def paso_mneme(c: Ctx) -> str:
    """B4 · preserva el diff de mneme_puente.py y enseña los comandos; no commitea."""
    if c.espacio is None:
        print("    falta --espacio")
        return NOT_RUN
    repo = c.espacio / "platform" / "harness"
    f = "mneme-puente/mneme_puente.py"
    if not (repo / f).is_file():
        print(f"    no existe {repo / f}")
        return NOT_RUN
    d = correr(["git", "diff", "HEAD", "--", f], repo)
    if d.returncode != 0:
        cola(d)
        return FAIL
    if not d.stdout.strip():
        print("    sin cambios pendientes en mneme_puente.py")
        return PASS
    if c.confirma("¿guardar el diff como respaldo?"):
        c.respaldo.mkdir(parents=True, exist_ok=True)
        (c.respaldo / "mneme_puente.pre-review.diff").write_text(d.stdout, encoding="utf-8")
        print(f"    guardado en {c.respaldo / 'mneme_puente.pre-review.diff'}")
    rama = correr(["git", "branch", "--show-current"], repo).stdout.strip()
    print(f"    rama actual: {rama}. Es un cambio de mensajes (403 insufficient_scope) y de "
          "descripción de herramienta.\n    Si es independiente del MR !3, desde la rama que corresponda:\n"
          f"      git -C {repo} add {f}\n"
          f"      git -C {repo} commit -m 'fix(mneme-puente): explica el 403 insufficient_scope y acota la descripción'\n"
          "    Añada antes una prueba que fije el mensaje 403.")
    return MANUAL


def paso_antigravity(c: Ctx) -> str:
    """Gemini se retiró; Antigravity es el runtime vigente. Sólo mide, no aprueba."""
    r = correr([sys.executable, str(REFUTO / "refuto.py"), "doctor"], REFUTO)
    lineas = [l for l in r.stdout.splitlines()
              if any(k in l.lower() for k in ("antigravity", "gemini"))]
    for l in lineas:
        print(f"      {l.strip()}")
    print("    Gemini ya no se usa: su aviso de deriva es informativo mientras siga instalado.\n"
          "    Antigravity: su contrato de admisión (2.32) se midió; confirme su versión instalada "
          "arriba y, si no coincide, remida con una carga real del gancho.")
    return MANUAL


PASOS = {"parche": paso_parche, "codex": paso_codex, "lock": paso_lock,
         "ponytail": paso_ponytail, "mneme": paso_mneme, "antigravity": paso_antigravity}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--espacio", help="ruta al espacio gobernado (p. ej. TELHAR)")
    p.add_argument("--solo", choices=list(PASOS), action="append",
                   help="ejecuta sólo este paso (repetible)")
    p.add_argument("--simular", action="store_true", help="no escribe nada")
    p.add_argument("--si", action="store_true", help="no pregunta")
    p.add_argument("--respaldo", default=str(Path.home() / ".refuto-fase-d-respaldo"))
    a = p.parse_args(argv)
    c = Ctx(a)
    resultados: dict[str, str] = {}
    for nombre in (a.solo or list(PASOS)):
        print(f"\n▶ {nombre}: {PASOS[nombre].__doc__}")
        try:
            resultados[nombre] = PASOS[nombre](c)
        except KeyboardInterrupt:
            print("\n    interrumpido: no se ejecuta ningún paso más")
            resultados[nombre] = NOT_RUN
            break
        except (OSError, subprocess.SubprocessError, EOFError) as exc:
            print(f"    error: {exc}")
            resultados[nombre] = FAIL
    print("\nResumen")
    for n, e in resultados.items():
        print(f"  {e:8} {n}")
    return 0 if all(e in (PASS, NOT_APPLICABLE) for e in resultados.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
