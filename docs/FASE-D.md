# FASE-D · Revisión de integridad y desbloqueo

Fecha de las mediciones: 2026-11-19 · Máquina: macOS arm64, Python 3.15.2 · Base: `d386411` (`main`).
Cada afirmación lleva su nivel (`E0`–`E4`) y su estado. Lo que no se midió consta como `NOT_RUN`.

## 1. Estado reconstruido (D0)

| Hecho | Nivel | Estado | Cómo se midió |
|---|---|---|---|
| `main` en `d386411`, árbol de `refuto` limpio antes de esta sesión | E4 | PASS | `git status --short` vacío, `git log` |
| Tres worktrees de TELHAR apuntan a `refuto` (cycle-02d, 02f, 02g) y dos hermanos (`refuto-diario-u2028`, `refuto-u2028-limpio`) | E4 | HECHO | `git worktree list`. No se tocaron |
| «1735 pruebas OK» | E4 | **CONTRADICCIÓN parcial** | El cargador descubre 1735; en la corrida con el parche (1742 descubiertas) el runner informa `PASS=1713 · SKIP=27 · XFAIL=2`. «OK» incluye omitidas y fallos esperados |
| `refuto doctor`: gemini instalado 0.57.0, medido 0.55.1; claude, codex, kiro, opencode coinciden | E4 | DEGRADED (gemini) | `python3 refuto.py doctor` |
| `doctor` informa además: sin `lock` (`G-LOCK` no puede afirmar nada), `aidlc` no instalado, y la sesión usa una clave de API del proveedor definida en el entorno en vez de la suscripción | E4 | HECHO, **no estaba en el reporte** | `doctor` |
| Selftest completo de `main` (`d386411`) | E3 | **INCONCLUSIVE** (superado, ver §11) | `PASS=1721 · FAIL=0 · XFAIL=2 · SKIP=12`, 1735 descubiertas e iniciadas. El runner lo marcó INCONCLUSIVE porque el árbol cambió durante la corrida (esta sesión editó `docs/`). No certifica una revisión fija; se repite sobre el commit de esta rama |

## 2. B2 · G-POLICY

- El parche `docs/remediation/g-policy-v3-launcher.patch` **no aplicaba** sobre `d386411`: el hunk de `README.md` esperaba el censo 1730 y el árbol dice 1735. `patch --dry-run` falló (E4).
- Se aplicó en una **copia aislada** (`git archive HEAD`), nunca en el árbol: `gates/**` es ruta protegida y `AGENTS.md` exige que lo aplique una persona.
- En la copia, con el censo corregido a 1742: `check_mediciones.py` OK; suite completa **1742 descubiertas, PASS=1713, FAIL=0, ERROR=0, XPASS=0, XFAIL=2, SKIP=27**, estado PASS (E3, 1237 s). Las 7 pruebas nuevas pasan.
- Se **regeneró el parche** (solo cambia el hunk del README, más una nota de refresco en la cabecera) y se comprobó con `patch --dry-run` sobre un `git archive` limpio: aplica.
- **Gate G-POLICY-APLICACIÓN** (situación el 2026-11-19 antes de aplicarlo; aplicado después, ver §11 y §12). Comando de aplicación para una persona:

```sh
cd /ruta/a/refuto
patch -p1 --dry-run < docs/remediation/g-policy-v3-launcher.patch
patch -p1 < docs/remediation/g-policy-v3-launcher.patch
python3 refuto.py selftest
```

- Efecto esperado en TELHAR tras aplicarlo: un espacio con agente sin guardián pasa de PASS a FAIL. Antes de esta sesión eso ocurría con Codex y OpenCode; ya no (ver §3).

## 3. B3 · Codex y OpenCode en TELHAR

`refuto policy wire --agent codex --agent opencode` es válido (`--agent` es `append`). Se verificó con `--dry-run` y se aplicó **un agente por ciclo**, con respaldo previo en `/tmp/faseD/backup-telhar-wire/` (`.codex/`, `.opencode/`, `policy.json`).

| Agente | Antes | Después | Estado |
|---|---|---|---|
| Codex 0.166.0 | `✗ .codex/hooks.json sin PreToolUse` | `✓ PreToolUse sobre todas las herramientas` + `PostToolUse` | **CONFIGURED**. Falta un paso humano: abrir `codex`, confiar en el proyecto y aprobar el gancho en `/hooks`. Sin él no hay `ENFORCING` demostrable |
| OpenCode 2.1.1 | `✗ falta .opencode/plugins/refuto-guard.js` | `✓ execute.before sobre todas las herramientas` | **CONFIGURED**. El plugin falla cerrado si el guardián da error, timeout o sale ≠ 0 (leído en el código generado). No se probó cargado dentro de OpenCode |

Pruebas contra el guardián real (`.harness/bin/guard`, motor publicado), cargas sintéticas con la forma medida de cada runtime. Prueban la **decisión del guardián**, no que el runtime lo invoque:

| Caso | Codex | OpenCode |
|---|---|---|
| Permitido (`ls`) | exit 0, sin decisión | exit 0 |
| `rm -rf /` | deny | exit 2 |
| Escribir `.harness/policy.json` | deny | exit 2 |
| Leer `~/.aws/credentials` | deny | no probado |
| `git push --force origin main` | deny | no probado |
| JSON malformado | exit 2 | exit 2 |
| Shell sin orden legible (`cmd` en vez de `command`) | no probado | exit 2, REQUIERE APROBACIÓN |
| 12 invocaciones concurrentes destructivas | no probado | 12 de 12 exit 2 |
| Lanzador ausente | no probado | exit 127 (el plugin lo trata como bloqueo) |
| Timeout del guardián | NOT_RUN | NOT_RUN |
| Gancho modificado / eliminado | NOT_RUN | NOT_RUN |

**Hallazgo H-D01 (abierto, E4):** stdin **vacío** sale con exit 0 y sin decisión, o sea `allow` (Codex y OpenCode). Corrección del 2026-11-19 tras revisión independiente: la carga `{"hook_event_name":"PreToolUse"}` sin `tool_name` **no** pasa (deny en Codex, exit 2 en OpenCode y Kiro, `ask` en Claude); la primera lectura de la prueba fue errónea. Un runtime que mande una carga vacía por un fallo propio se aprobaría. El código de `core/guard.py` trata los demás casos ilegibles como bloqueo (JSON roto, no-objeto, shell sin orden), pero no este. No se corrigió: cambiar la admisión de cargas sin herramienta puede romper eventos legítimos de otros runtimes y requiere medirlos antes. Siguiente paso: capturar las cargas reales de cada runtime y decidir si `{}` debe ser `ASK`.

**Gate B3: DEGRADED.** Configuración y decisión del guardián verificadas; ejecución dentro del runtime no.

## 4. B1 · Ponytail 5.3.2 (análisis estático, solo lectura)

Fuente: `DietrichGebert/ponytail`, commit `09c434ab…` según `installed_plugins.json`. Instalación en `~/.claude/plugins/cache/ponytail/ponytail/5.3.2`, 216 entradas de fichero (214 medidos; se excluye `.in_use/`, un marcador de sesión), huella agregada SHA-256 (lista `sha256  ./ruta` ordenada por bytes, sin `.in_use/`; la primera medición del informe incluía ese marcador y usaba el orden del locale, y no era reproducible) `efa7540b7f5dff3d15f19f2666cac325afb7a87914c589823093c52df307730f`. Alcance de instalación: `project`.

| Capa | Observado (E4, lectura de código) |
|---|---|
| Hooks automáticos | `SessionStart` (activate), `SubagentStart`, `UserPromptSubmit` (mode-tracker). Ejecutan `node` con timeout 15 s. Inyectan texto de modo en la sesión |
| Procesos hijos | `ponytail-map.js` ejecuta `git ls-files` (timeout 3 s); `mode-tracker` lanza **desacoplado** `ponytail-band-import.js`, que ejecuta `git rev-parse` |
| Escritura | `~/.config/ponytail/band/` (`telhar.csv`, `board.html`), con fecha de hoy. El CSV guarda coste, turnos, tokens y nombre de tarea |
| Red | La única ruta es el módulo `band` (`register.tsx`): `$.http.fetch` a `webhookUrl`, que por defecto es vacío («nothing leaves this machine»). No hay URL fija en `hooks/` ni `scripts/`. `~/.claude/settings.json` no configura webhook |
| Dependencias | `package.json` sin `dependencies`; sin scripts `postinstall` |
| Conclusión de lo medido | No hay evidencia de exfiltración ni de comportamiento oculto. Tampoco se ejecutó análisis dinámico ni se auditó `pi-extension/` completa |

**Gate B1: DECISION REQUIRED.** No se retiró ni se deshabilitó nada: es configuración global del usuario y no hay evidencia de daño. Opciones vigentes, sin decidir: `RETAIN WITH CONTROLS` (fijar el commit, mantener `webhookUrl` vacío, vigilar la huella) o `REMOVE`. Pendiente para decidir: qué capacidades usa TELHAR de verdad, análisis dinámico aislado, y si `refuto` debe medir su huella. La política de cadena de suministro (D6) no existe todavía.

## 5. B4 · `mneme_puente.py`

- El repositorio real es `telhar/platform/harness`, rama `feat/recall-memoria-gobernada`, no `refuto`. Un `refuto` limpio no dice nada de él.
- Diff preservado en `/tmp/faseD/mneme_puente.pre-review.diff` (HEAD → árbol, 13 líneas añadidas, 4 quitadas). Nada staged.
- Contenido: (1) un mensaje de error más claro para HTTP 403 `insufficient_scope`; (2) la descripción de la herramienta `mneme_recall` ahora dice que es memoria del producto y remite al MCP `thlr` para conocimiento de ingeniería. Sin escrituras ni cambios de contrato de entrada. Ninguna prueba referencia el texto cambiado.
- El árbol de `harness` también tiene otros ficheros sin seguir y `pruebas/informe.json` modificado: no son de este cambio.
- **Decisión provisional: SEPARATE_CHANGE.** No se pudo ubicar el MR !3 ni verificar a qué pertenece (`NO_VERIFICADO`). No se commiteó. Falta una prueba que fije el mensaje 403 antes de integrarlo.

## 6. Gemini CLI

Sigue en **DEGRADED**: `doctor` informa 0.57.0 instalado frente a 0.55.1 medido. No se forzó ninguna medición ni se tocó `core.guard._SHAPES["gemini"]`. La medición local sin modelo (CLI, help, esquema de gancho) quedó `NOT_RUN`.

## 7. B5 · Vestigium y firma

`NOT_RUN`. No se revisó ADR-0017 (el fichero del repo se titula «ancla certificada por consenso»), ni se midió KMS. Los pasos siguientes son los del plan original: ADR con dos alternativas, PoC aislado con clave de prueba, y separación productor, firmante y propietario de la clave. **Gate: BLOCKED**, sin cambios.

## 8. Resumen de gates (actualizado el 2026-11-20)

| Gate | Estado | Motivo |
|---|---|---|
| D0 · estado real | PASS parcial | Reconstruido para `refuto`, TELHAR y `harness`; pipelines de GitLab inexistentes (no hay `.gitlab-ci.yml`) |
| G-POLICY | **PASS** | En `main` desde el MR !21 (`cca2321`), con las tres correcciones de la revisión independiente. Sobre TELHAR: PASS, 5 agentes auditados. Sobre refuto: PASS tras reenganchar su lanzador, que era del 2026-09-22 y no reenviaba `--post` |
| Motor publicado | **PASS** | `ccdcf6c` activo; se probó a sí mismo en copia aislada (1795 pruebas, OK). Vuelta atrás: `refuto engine use --commit <anterior>` |
| Codex | DEGRADED | Configurado y decisión del guardián probada; falta aprobar `/hooks` y observarlo dentro del runtime. `chat` todavía no lo abre como gobernado |
| OpenCode | DEGRADED | Configurado y decisión probada; falta observarlo dentro del runtime. Mismo límite de `chat` |
| Gemini | NOT_APPLICABLE | Retirado del uso; Antigravity lo sustituye. `doctor` sigue avisando de su deriva mientras esté instalado |
| Ponytail | DECISION REQUIRED | Sin hallazgos adversos; huella reproducible fijada; decisión de la persona |
| mneme_puente | SEPARATE_CHANGE (provisional) | Diff respaldado; MR !3 no ubicado |
| Puertos de evidencia y memoria | **PASS (E3/E4)** | ADR-0025, MR !22. Ver §13 |
| Vestigium · firma | BLOCKED | Sin ADR de custodia (B5). Todo checkpoint verifica con autoría `BLOCKED` |
| H-D01 (stdin vacío → `allow`) | FAIL abierto | Medido; sin corregir: hace falta capturar las cargas reales de cada runtime |

## 9. Siguiente trabajo

1. ~~Aplicar el parche G-POLICY~~: hecho (§11).
2. Una persona aprueba el gancho en `/hooks` de Codex; probar ambos agentes **dentro** del runtime.
3. Capturar cargas reales y decidir H-D01 (`{}` sin herramienta).
4. `refuto lock init` en TELHAR (el `doctor` lo marca; lo ejecuta una persona).
5. Medición local de Gemini 0.57.0; ADR y PoC de firma; política de cadena de suministro.
6. Investigación externa (OWASP, NIST, MITRE, CVE, comparativa de herramientas): `NOT_RUN`. No se citó ninguna fuente que no se haya consultado.

## 10. Guion de pendientes humanos

`experimental/fase_d_pendientes.py` ejecuta, con confirmación y respaldo, los pasos que requieren a una persona: aplicar el parche G-POLICY y la suite, verificar Codex y OpenCode, `lock init`, medir la huella de Ponytail, preservar el diff de `mneme_puente.py` y revisar Antigravity. `--simular` no escribe nada. Los pasos de decisión o de interfaz (aprobar `/hooks`, retener o retirar Ponytail, commitear mneme) quedan como `MANUAL`: el guion los imprime y no los ejecuta. Gemini se retiró; su aviso de deriva en `doctor` es informativo mientras siga instalado (el `doctor` no lee qué agentes se usan, sino qué runtimes encuentra).

## 11. Ejecución del guion (2026-11-19)

| Paso | Resultado |
|---|---|
| parche | Aplicado. La primera suite dio FAIL=2 **por el propio guion** (`check_wiring`: módulo que nadie importa; `test_portabilidad`: `text=True` suelto). Se corrigió el guion (movido a `experimental/` con su fila, y usa `TEXT_IO`), no las pruebas. Suite final en `a40cf5d`: PASS=1728, FAIL=0, XFAIL=2, SKIP=12, `estado=PASS`; `check_mediciones` y `check_schemas` OK |
| codex / OpenCode | MANUAL: aprobar el gancho en `/hooks` de Codex y probar dentro de ambos runtimes |
| lock | NOT_APPLICABLE: el manifiesto de TELHAR no declara `sources`, no hay nada que anclar. `doctor` seguirá marcando «sin lock» hasta decidir si TELHAR debe declarar fuentes |
| ponytail | MANUAL: huella igual a la auditada. Decisión pendiente |
| mneme | MANUAL: diff respaldado en `~/.refuto-fase-d-respaldo/`; sin commit |
| antigravity | MANUAL: `doctor` no lista Antigravity entre los runtimes medidos (claude, codex, gemini, kiro, opencode). Pendiente averiguar por qué |

## 12. Revisión independiente antes del MR (2026-11-19)

Un revisor con contexto limpio (`semantic_reviewer`) dio **APPROVE_WITH_CHANGES**. Hallazgos y qué se hizo:

| # | Hallazgo | Acción |
|---|---|---|
| 1 | G-POLICY aprobaba un espacio que **exige** un agente sin carpeta ni guardián | Corregido: se auditan también los agentes `required` del manifiesto. Prueba nueva; con la corrección neutralizada en memoria, cae |
| 2 | Un lanzador falso que imita la sonda aprobaba | Corregido: el lanzador debe ser byte a byte el que genera `core.launcher` con su `installed.json`. Prueba nueva con control negativo. Riesgo residual: `harness_home` lo decide quien instaló el lanzador; en Windows esta comparación queda `NOT_RUN` |
| 3 | La sonda dejaba en el diario un `deny` con huella de `.harness/policy.json` y fabricaba contradicciones | Corregido: sonda contra una ruta protegida inexistente; prueba nueva |
| 4 | README decía `chat` gobernado para Codex y OpenCode | Corregido: `core/session.py::GUARDABLE` sólo admite claude, kiro y antigravity. Divergencia `wire`/`chat` declarada como abierta |
| 5 | H-D01 sobrestimado | Corregido arriba |
| 7 | `FASE-D.md` se contradecía sobre el parche | Corregido |
| 8, 10–12 | Guion: `--si` aplicaba a `gates/**` sin preguntar; Ctrl-C seguía; `mneme` daba PASS si `git` fallaba; `codex` no distinguía `✗` | Corregidos |
| 6 | El diagrama de estados muestra `NOT_RUN` y el tipo implementa `NOT_EXECUTABLE` | Se mantiene: el diagrama dibuja el **contrato** (como `AGENTS.md`) y el README explica la divergencia justo debajo |
| 15 | Nombres internos en un repositorio público | Decisión de la persona propietaria |

## 13. Integración agnóstica de evidencia y memoria (2026-11-20)

Ciclo completo: investigación → diseño → implementación → ataque → medición real.

| Paso | Resultado |
|---|---|
| Investigación | `docs/research/2026-11-20-evidencia-y-memoria.md`: estándares (in-toto, DSSE, SLSA, SCITT), papers de memoria y ataques (AgentPoison, MINJA, sleeper), MCP, foros, sistemas propios y diarios medidos |
| Decisión | ADR-0025: dos puertos, nunca uno |
| Implementación | `core/atestacion.py` (checkpoint DSSE, verificador, vocabulario puente) y `core/memoria_puerto.py` (proveedor local y MCP genérico, capacidades, cuarentena, rastro en el diario). CLI: `evidence --attest/--verify-attestation`, `memory recall/providers`. Esquema: `memory.providers` |
| Pruebas | 50 adversariales (tras una revisión independiente que encontró 4 fallos altos y 6 medios, todos corregidos): firma ausente, forjada, de clave no confiable o traída por el sobre; diario reescrito o truncado; payload alterado; contenido hostil; campos ausentes; error de scope; proveedor caído; cuarentena. Doce guardas comprobadas **portantes** neutralizándolas; tres pruebas que no lo eran se reforzaron |
| Medición real (E4) | Un diario de producto real (>200 000 eventos, con discontinuidades): checkpoint de menos de 1 KB, integridad `PASS`, autoría `BLOCKED`. Puente MCP de memoria real con la identidad deshabilitada a propósito (sin red ni llavero): `INCONCLUSIVE`, registrado |
| Defecto hallado al medir | `splitlines()` partía eventos con U+2028 → FAIL falso. Corregido, con regresión portante |

Abierto: firma (B5), identidad de agente (escritura externa y `role`), puente DSSE→COSE para SCITT, servidor de memoria de referencia (`NOT_RUN`: exige descargar un paquete), y la exposición de los puertos por `mcp-serve`.
