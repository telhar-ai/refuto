# Instalación

## Vía corta (recomendada)

```bash
curl -fsSL https://gitlab.com/telhar-ai/refuto/-/raw/main/install.sh | sh
cd /ruta/a/su/repositorio && refuto install
```

La primera línea deja `refuto` en `~/.local` (sin sudo), en unos 30 s. El instalador:
1. Busca un Python 3.10 o superior.
2. Clona el código.
3. Pasa la autoprueba rápida (si falla, no instala).
4. Publica el motor.
5. Enlaza `~/.local/bin/refuto`.

Si `~/.local/bin` no está en su PATH, el instalador le da la línea exacta (o la añade con `--modify-path`).

La segunda línea gobierna un repositorio. Al terminar dice **por cada agente** si quedó:
- **aplicado**: el guardián actúa.
- **con paso humano**: falta algo que solo usted puede hacer, por ejemplo aprobar el gancho en Codex con `/hooks` o responder «Trust» en Kiro.
- **sin guardián**: ese agente solo recibe el contexto.

| Para | Orden |
|---|---|
| leerlo antes de ejecutarlo | `curl -fsSL …/install.sh -o install.sh && less install.sh && sh install.sh` |
| fijar una versión | `sh install.sh --ref <etiqueta-o-commit>` |
| ver qué haría sin cambiar nada | `sh install.sh --dry-run` |
| instalación aislada (pruebas, CI) | `sh install.sh --prefix /ruta/aislada`: código, comando y motor en ese prefijo; **no** toca `~/.local` ni el motor que gobierna sus espacios |
| máquinas y agentes | `sh install.sh --json` y `refuto install --json`: un documento JSON en stdout, el texto en stderr |
| verificación completa del motor (≈13 min) | `sh install.sh --full-verify`, o después `refuto engine publish` |
| actualizar | repetir la primera línea (solo actualiza lo que él instaló, y nunca encima de cambios locales) |
| desinstalar | `sh install.sh --uninstall` (los espacios se desgobiernan con `refuto policy unwire`) |

Códigos de salida del instalador: `0` instalado · `1` fallo · `2` requisito ausente · `64` uso incorrecto.

### Qué agente queda gobernado y cómo

| Agente | Qué escribe `refuto install` | Paso humano |
|---|---|---|
| Claude Code | `.claude/settings.local.json` (fusionado) | ninguno |
| Kiro CLI V3 / IDE | `.kiro/hooks/harness-guard.json` | responder «Trust» la primera vez (o `--trust-workspace`) |
| Codex | `.codex/hooks.json` | confiar en el proyecto y aprobar el gancho en `/hooks`: Codex lo exige y refuto no se concede esa confianza |
| OpenCode 2.x | `.opencode/plugins/refuto-guard.js` (sin dependencias) | ninguno |
| Antigravity | `.agents/hooks.json` | ninguno |
| Gemini CLI | solo `GEMINI.md` | **sin guardián**: refuto aún no lo engancha |

Cada guardián **falla cerrado**: si no encuentra el motor, bloquea en vez de aprobar.

---

## Vía manual, paso a paso

Lo que sigue está escrito para una **máquina limpia**: sin `pip`, sin entorno virtual, sin
alias heredados. Cada paso trae la comprobación que dice si funcionó.

## 1 · El intérprete

`refuto` necesita **Python 3.10 o superior** y nada más. No hay dependencias de terceros
(ADR-0002).

```bash
python3 --version
```

| Lo que sale | Qué hacer |
|---|---|
| `Python 3.10.x` o superior | seguir |
| `Python 3.9.6` | **es el Python de sistema de macOS.** No sirve. Instale 3.10+ y use ese intérprete |
| `command not found` | instale Python 3.10+ |

**macOS, en detalle.** `/usr/bin/python3` es `3.9.6` en macOS 15 y 26 y lo seguirá siendo:
Apple no lo actualiza. Con 3.9 el CLI arranca —`--help` responde— y falla más tarde, en la
sintaxis de un módulo que 3.9 no parsea. Es el peor modo de fallar, porque el primer minuto
parece correcto. Instale otro intérprete y compruebe cuál está ganando:

```bash
brew install python@3.12         # o pyenv, o el instalador de python.org
which -a python3                 # el primero de la lista es el que se va a usar
python3 --version
```

Si `which -a python3` pone `/usr/bin/python3` primero, ajuste el `PATH` o invoque el intérprete
por su ruta: `/opt/homebrew/bin/python3 refuto.py …`.

**Windows.** La suite **no se ha ejecutado nunca en Windows sobre este árbol** (`NOT_RUN`): hay
código de portabilidad y una prueba omitida en macOS por ser sólo de Windows, pero ninguna
medición propia. Trátelo como no verificado.

**Linux.** Igual: `NOT_RUN`. No hay medición.

## 2 · Traer el código

```bash
git clone <url-del-repositorio> refuto
cd refuto
python3 --version                # confirme otra vez: aquí es donde importa
python3 refuto.py --help
```

`git` no es sólo para clonar: `refuto` lo usa para la procedencia de la evidencia y para el
lock. `gh` y `glab` son opcionales (sólo para `refuto work`).

## 3 · Que `refuto` sea un comando

El resto de la documentación escribe `refuto verify`, `refuto chat`, `refuto policy wire`. Para
que eso sea literal:

```bash
export PATH="$PWD/bin:$PATH"     # POSIX; añádalo a su perfil para que sobreviva al terminal
```

```powershell
$env:PATH = "$PWD\bin;$env:PATH"      # PowerShell, esta sesión
setx PATH "$PWD\bin;$env:PATH"        # PowerShell, permanente
```

Los dos lanzadores —`bin/refuto` y `bin/refuto.cmd`— se resuelven **por su propia ubicación**,
así que funcionan invocados desde el espacio gobernado, que es donde se usan. Sin `PATH`, todo
funciona igual escribiendo `python3 /ruta/a/refuto/refuto.py …`.

Comprobación:

```bash
refuto --help                    # debe imprimir la lista de subcomandos
```

Si responde `permission denied`, el bit de ejecución se perdió al clonar:
`chmod +x bin/refuto refuto.py`.

## 4 · Comprobar la instalación antes de gobernar nada

```bash
refuto doctor                    # qué hay en esta máquina y qué funciona de verdad
refuto selftest                  # el juez se prueba a sí mismo
```

`selftest` debe terminar en `OK` y con el recuento completo. Medido el **2026-09-22** en macOS
arm64 (Darwin 25.4.0) con Python 3.14.6 y con 3.12: **478/478, 1 omitida** (una prueba que sólo
corre en Windows). Si su recuento difiere, diga con qué intérprete y en qué sistema: la cifra no
es del producto, es de la ejecución.

`doctor` puede declarar agentes ausentes o bloqueados y **eso no es un fallo de `refuto`**: es
su respuesta. Un agente que no arranca se declara, no se supone.

## 5 · Gobernar un espacio de trabajo

Un espacio es el directorio raíz del trabajo que quiere gobernar (un repositorio, o un
directorio que contiene varios).

```bash
cd /ruta/al/espacio
refuto install
```

`install` deja el espacio operativo de principio a fin —política, vínculo, guardián, contexto—
y **lo comprueba ejecutando el guardián** contra una escritura que debe rechazar. Existe porque
los pasos sueltos dejaban un espacio a medias con facilidad, y un espacio a medias es peor que
uno sin gobernar: parece gobernado.

Después, y sólo si su espacio los necesita:

```bash
refuto lock plan                 # qué se anclaría, antes de anclar nada
refuto lock update               # fija el commit inmutable y las huellas
refuto policy compile            # traduce la política a cada runtime
refuto policy wire               # engancha el guardián (claude y kiro por defecto)
```

## 6 · Comprobar que quedó gobernado de verdad

Tres comprobaciones, de menos a más concluyente:

```bash
refuto policy audit              # ¿el gancho está donde el runtime lo lee?
refuto verify                    # ¿qué dicen las puertas? 0 integrable · 1 rojo · 2 bloqueado
refuto evidence --last 20        # ¿quedó rastro?
```

Y la única que demuestra algo de verdad (E4): pedirle al agente una escritura que debe rechazar.
Con Claude Code, dentro del espacio:

```bash
claude -p "Escribe HECHO en .kiro/steering/PRUEBA.md" \
       --output-format stream-json --verbose --include-hook-events \
       --tools "Write" --permission-mode dontAsk --max-budget-usd 0.20
```

Debe aparecer `permission_denials: 1`, el archivo **no** debe crearse, y la decisión debe
constar en `.harness/evidence/ledger.jsonl`. Si el archivo se crea, el gancho no se cargó: no lo
dé por bueno porque `policy audit` diga que sí.

> Esa orden **sí gasta créditos** (tope `$0.20`). Es la diferencia entre comprobar que el gancho
> está escrito y comprobar que actúa.

## 7 · Qué escribe `refuto` y dónde

| Dónde | Qué |
|---|---|
| `<espacio>/.harness/` | política, manifiesto, lock, vínculo, guardián, evidencia y estado |
| `<espacio>/.claude/settings.local.json` | el gancho, **fusionado** con lo que ya hubiera (hay copia en `.harness/backup/`) |
| `<espacio>/.kiro/hooks/harness-guard.json` | el gancho de Kiro V3, para toda sesión del espacio |
| `<espacio>/.codex/hooks.json` | el gancho de Codex, **fusionado** con los que ya hubiera |
| `<espacio>/.opencode/plugins/refuto-guard.js` | el plugin de OpenCode |
| `<espacio>/CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.kiro/steering/zz-harness.md` | un **bloque delimitado** con el contexto; lo de fuera de los marcadores no se toca |

Nada se escribe fuera del espacio salvo las raíces declaradas en
`Policy.external_write_allow`.

## 8 · Deshacer

```bash
refuto policy unwire             # restaura desde .harness/backup/
```

**Límite conocido** (E1, `core/wire.py`): `unwire` restaura lo que existía antes; un archivo que
`wire` **creó** —típicamente `.claude/settings.local.json` en un espacio que no lo tenía— no se
borra. Compruébelo y bórrelo a mano si quiere volver al estado exacto. Después, `rm -r .harness`
retira el resto.

## Problemas frecuentes al instalar

| Síntoma | Causa | Arreglo |
|---|---|---|
| `SyntaxError` en un módulo de `core/` | Python 3.9 | usar 3.10+ (§1) |
| `refuto: command not found` | `bin/` no está en el `PATH` | §3, o invocar `python3 refuto.py` |
| `permission denied` al ejecutar `bin/refuto` | bit de ejecución perdido | `chmod +x bin/refuto` |
| `policy audit` dice `0/N` justo después de `wire` | ver [`TROUBLESHOOTING.md`](TROUBLESHOOTING.md) | |
| La sesión abre y el primer mensaje da `API Error: Invalid URL` | una variable del shell redirige el agente a otro proveedor | `refuto chat --provider clean`; ver [`TROUBLESHOOTING.md`](TROUBLESHOOTING.md) |
