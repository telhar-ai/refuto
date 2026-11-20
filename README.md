<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/lockup-h-inverse.svg">
    <img src="assets/brand/lockup-h.svg" alt="TELHAR" width="380">
  </picture>
</p>

# refuto

**Gobierno de agentes de código: lo que el agente dice que hizo, se demuestra o no cuenta.**

Una capa de gobierno para agentes de código, independiente del proveedor. No decide qué hace el
agente: decide **si lo que dice que hizo se puede demostrar**, y deja el rastro con el que
comprobarlo después.

Sólo biblioteca estándar. Python 3.10 o superior. Sin `pip install`.

<p align="center"><img src="assets/refuto-flujo.svg" alt="El agente intenta una operación; el gancho la entrega al guardián único, que la juzga con una política canónica y responde permitir, preguntar o denegar; cada decisión queda en un diario de sólo añadir." width="900"></p>

### Para quién, sin fricción

| Si es… | Haga esto | Qué recibe |
|---|---|---|
| **Una persona** | `refuto install` en su repositorio | Agente por agente: guardián aplicado, **paso que sólo usted puede dar** (con el comando exacto) o sin guardián. Nunca un «todo bien» genérico |
| **Un agente de IA** | Lea [`llms.txt`](llms.txt) o conecte `refuto mcp-serve` | Siete herramientas de lectura. No puede recablearse ni actualizarse a sí mismo: sería juez de sí mismo |
| **CI o una máquina** | `refuto <orden> --json` | Sobre `harness.envelope/v1`: estado de los seis, código de salida **derivado** del estado, y `next` con qué hacer y **de quién es el turno** (`persona` · `maquina` · `agente`) |

---

## El problema

Un agente de código bajo presión de contexto hace lo que sea por terminar la tarea, y «editar la
verificación para que pase» es una forma perfectamente razonable de terminarla si nadie lo
impide. A eso se suma que los agentes cambian de nombre, de banderas y de precio cada trimestre,
y que cada uno expresa sus permisos en un vocabulario distinto.

`refuto` responde a las dos cosas con la misma pieza: **una política escrita una vez**, compilada
al dialecto de cada runtime y aplicada por **un único guardián** que todos los ganchos invocan; y
un contrato de estados donde «no pude comprobarlo» no acaba en verde.

La regla que ordena el resto: **un agente no puede ser juez de sí mismo.**

## Arranque en un minuto

```bash
curl -fsSL https://gitlab.com/telhar-ai/refuto/-/raw/main/install.sh | sh   # ~30 s, sin sudo
cd /ruta/a/su/repositorio && refuto install                                   # gobierna ese repo
```

`refuto install` termina diciendo, agente por agente, si el guardián quedó aplicado, si falta un
paso que sólo usted puede dar (Codex exige aprobar su gancho en `/hooks`), o si ese agente no
tiene guardián. Para máquinas y agentes, los dos comandos aceptan `--json`. Detalle, versiones
fijadas, desinstalación y la vía manual: [`INSTALL.md`](INSTALL.md). Para agentes de IA:
[`llms.txt`](llms.txt).

## Las tres capas

**1 · Motor de sesión.** Lanzador, informe de sesión, **una política canónica** compilada al
gancho `PreToolUse` de cada runtime, y un diario de evidencia (`.harness/evidence/ledger.jsonl`,
sólo añadir, con procedencia). El informe de sesión llega al agente antes del primer turno: dónde
está, qué no puede tocar, y que lo aplica un programa fuera de su control.

**2 · Método por etapas.** El espacio declara su método en `.harness/pipeline.json` y `refuto` lo
**lee**; no lo impone. El método de referencia con el que se construyó esto tiene siete etapas
—`AUDIT → DESIGN → IMPLEMENT → TEST → E2E → DEPLOY → RUNTIME`— y una escala de evidencia
`E0…E4`. Un espacio que no declara método no recibe uno inventado: la sección simplemente no
aparece. Aparte, y sin relación con esa escala, el motor de ejecución de `refuto` tiene su propio
ciclo de **13 fases** con criterio de entrada y de salida (ver [`docs/lifecycle/`](docs/lifecycle/)).

<p align="center"><img src="assets/refuto-estados.svg" alt="Los seis estados del contrato: PASS, FAIL, BLOCKED, NOT_RUN, INCONCLUSIVE y NOT_APPLICABLE. Un ámbito vacío nunca aprueba." width="900"></p>

**3 · Contrato de estados.** `PASS` · `FAIL` · `BLOCKED` · `NOT_RUN` · `INCONCLUSIVE` ·
`NOT_APPLICABLE`, y la regla de la que se derivan las demás: **un ámbito vacío nunca aprueba**.
Una comprobación que no encontró nada que comprobar no ha pasado.

> Estado medido del vocabulario, 2026-09-23 (E2, `core/model.py::STATUSES`): el motor
> implementa **`PASS` `FAIL` `BLOCKED` `NOT_EXECUTABLE` `NOT_APPLICABLE` `INCONCLUSIVE`** —
> seis. `INCONCLUSIVE` se añadió para poder decir «las dos fuentes de verdad no coinciden»,
> que es el estado en el que queda un artefacto de evidencia que contradice al diario. `NOT_RUN`
> sigue siendo vocabulario del método, no del tipo: describe una comprobación que nadie lanzó,
> y el tipo sólo existe cuando algo se ejecutó. Varias puertas siguen usando `BLOCKED` para
> decir «aquí no aplica» (`gates/g_sdd.py`): divergencia conocida, no capacidad.
>
> Y la regla tiene ahora forma ejecutable: **`PASS` exige cobertura declarada**
> (`Result.scope`). Una puerta que aprueba sin decir cuántos sujetos observó no produce una
> corrida integrable. Ver [`docs/assurance/FORMAL-MODEL.md`](docs/assurance/FORMAL-MODEL.md).

## Qué hace, concretamente

**`which` no es prueba de nada.** Un agente pasa por cinco peldaños —`NOT_INSTALLED`,
`INSTALLED`, `STARTABLE`, `FUNCTIONAL`, `VERIFIED`— y `refuto` declara en cuál se detuvo y por
qué, incluida la firma del binario nativo (`VALID`, `UNSIGNED`, `INVALID`, `REVOKED`). Un caso
observado el 2026-08-27 en macOS arm64: un agente resolvía en el `PATH`, declaraba versión y
macOS lo mataba al arrancar porque su certificado estaba revocado. `command -v` decía que sí.

**Se le pregunta al agente qué sabe hacer, con un handshake local.** ACP `initialize` sobre stdio
para quien lo habla; `system/init` del flujo `stream-json` para Claude Code; `initialize` de MCP
para Codex. Ninguno llama a un modelo. Para Claude Code el sondeo **sí envía un prompt** (`-p hi`)
con tope `--max-budget-usd 0.05`: el coste no está medido y no se afirma que sea cero.

**Una política, N compilaciones, un guardián.** La regla se escribe una vez; cada adapter la
traduce a su vocabulario **y declara qué parte no puede aplicar**. El guardián resuelve la ruta
(`realpath`) antes de compararla, así que un enlace simbólico no la sortea. Qué runtimes lo tienen
enganchado de verdad, abajo.

**La política se hereda hacia abajo y sólo se puede apretar.** Un espacio declara `extends` y
refina a su padre en la cadena `refuto → cliente → proyecto`: un hijo **añade y endurece, nunca
retira ni ensancha**. No es un merge — un merge deja que el hijo sustituya cualquier clave, y
sustituir es relajar cuando la clave es una restricción. En las listas de restricción el efectivo
es la unión, así que **no hay sintaxis para retirar una regla heredada**: no poder expresar la
violación es más fuerte que detectarla. La identidad va encadenada (el digest del hijo incluye el
del padre), de modo que un cliente que afloja cambia la identidad de todos sus proyectos aunque
ninguno se haya tocado, y cada evento del diario dice bajo qué política efectiva se decidió. Si la
cadena no resuelve —padre ausente, ilegible, en ciclo, o anclado a un digest que ya no coincide—
el guardián **deniega**: un espacio que dice heredar y corre sin su padre parece gobernado sin
estarlo. Estructura de referencia en [`examples/tres-capas/`](examples/tres-capas/), validada
ejecutando el guardián real. Un límite medido y no cerrado: con `policy wire --repos` el guardián
no asciende, así que la tercera capa no se lee — ver
[`docs/architecture/HERENCIA-REFUTO-CLIENTE-PROYECTO.md`](docs/architecture/HERENCIA-REFUTO-CLIENTE-PROYECTO.md).

**El lock ancla por commit, y se verifica antes de escribirse.** Nunca
`traer → reescribir el lock → comparar`, que es una tautología. Una etiqueta de git es mutable.

**Rol ≠ agente.** Un rol es una unidad de trabajo con contrato (22 en `roles/registry.json`); un
agente es un runtime que puede ejecutarlo. El router los empareja por capacidad y prefiere el
runtime donde la política sí se aplica.

## Qué runtime puede qué — y no es el mismo conjunto

Medido el 2026-11-19 sobre este árbol (E1/E2: lectura de código y `--help` del propio CLI; **no**
ejecución dentro de cada agente). Los cuatro verbos son independientes y confundirlos es el error
que esta tabla existe para impedir.

| Runtime | Sondeable (`probe`) | Sesión gobernada (`chat --agent`) | Guardián enganchable (`policy wire --agent`) | Dialecto de gancho (`core.guard --runtime`) |
|---|---|---|---|---|
| `claude` | sí | sí | **sí** | sí |
| `kiro` (V3) | sí | sí | **sí** | sí |
| `codex` | sí | **no** · `chat` aún no lo admite como gobernado | **sí** · exige aprobar el gancho una vez en `/hooks` | sí |
| `opencode` | sí | **no** · `chat` aún no lo admite como gobernado | **sí** · plugin `execute.before` | sí |
| `antigravity` | no (no hay adapter) | no | **sí** | sí |
| `gemini` | sí | no | **no** · retirado del uso | sí |

Lecturas obligadas de esta tabla:

- **«Enganchable» no es «protegido».** Que `policy wire` escriba el gancho y `policy audit` lo vea
  es **configurado**. Que el runtime lo invoque y obedezca su decisión es otra medición, y para
  `codex`, `opencode` y `antigravity` sigue en `NOT_RUN` (ver abajo).
- **`gemini` no tiene guardián enganchable** y ya no se usa. Mientras siga instalado, `refuto
  doctor` avisa de la deriva de su contrato (instalado 0.57.0, medido 0.55.1): es informativo. La
  política se compila a un artefacto que `policy wire` no engancha, y por eso **`chat` se niega a
  abrir un agente sin guardián** salvo que el manifiesto lo declare (`agents.<runtime>.unguarded:
  true`), y entonces abre con un aviso, no en silencio.
- **`chat` todavía va por detrás de `wire`.** Sólo abre como gobernados `claude`, `kiro` y
  `antigravity` (`core/session.py::GUARDABLE`). Codex y OpenCode ya se pueden enganchar, pero
  `chat` los sigue rechazando aunque estén enganchados: es una divergencia conocida, abierta.
- **`antigravity` tiene gancho y dialecto, y no tiene adapter ni sonda**: no aparece en la matriz de
  compatibilidad ni en `chat --agent`.
- **El guardián falla cerrado.** Una carga que no es JSON, que no es un objeto, o una herramienta de
  shell sin orden legible, no se aprueba. Un hueco abierto y medido: una carga **vacía** (stdin sin
  bytes) sale `allow` (hallazgo H-D01, [`docs/FASE-D.md`](docs/FASE-D.md) §3).
- La capa que ningún agente puede tocar sigue siendo la tercera: **rama protegida y CI**.

## Qué está probado y a qué nivel (E0–E4)

`E0` dicho · `E1` documentado o leído en el código · `E2` reproducible con un comando · `E3`
probado por la suite automática · `E4` observado en ejecución, fechado.

| Afirmación | Nivel | Evidencia |
|---|---|---|
| Línea base histórica del runner anterior | **E3 · FAIL** | `python3 refuto.py selftest` → **1501/1502**, **1 fallan**, según el contador anterior que incluía omisiones y fallos esperados. Desglose: 1485 éxitos ordinarios, 1 fallo, 12 omisiones, 4 fallos esperados. Corrida 2026-10-31, máquina M1, macOS arm64, Python 3.15.0, base `ec40977` con huellas de fuentes iguales al inicio y al cierre. El fallo comparaba el denominador histórico con el censo actual; se corrigió separando esos ámbitos. Esta fila conserva el resultado histórico, no declara el resultado de un árbol posterior. |
| **Una firma de testigo forjada se ignoraba en silencio**, y las pruebas que decían cubrirla pasaban por el motivo equivocado | **E4** | `core/protocol.py` leía `evidence_requirements` sólo DENTRO de `claim`; `test_V13_fake_ed25519_witness_signature` y `test_E2E_F_malicious_agent_combined_attack` lo mandaban en la **raíz de `params`**, donde no se lee. Medido con `gates.base.run_all` fijado en `PASS` para apartar el ruido de puertas: la forma de la raíz daba **`PASS` y `can_advance=True`** — idéntico a no mandar testigo alguno— frente a `FAIL`/`False` de la forma normativa (`docs/11-protocol.md` §2.1, `adapters/aidlc_bridge.ts::Claim`). El `BLOCKED` que se observaba venía de las puertas, no del control. Arreglado rechazando la forma mal puesta con `INVALID_PARAMS` en vez de tolerar las dos, y la guarda se comprobó **portante**: neutralizándola en memoria, sin tocar el fichero, V13 cae. Mismo diagnóstico destapó que `test_p6_mutated_evidence_invalidates_decision` era **vacua** —usaba `witness_signature`/`witness_public_key` sin el sufijo `_hex` que el protocolo lee, y sólo afirmaba sobre `can_advance`, ya `False` por las puertas—: pasaba igual con firma válida y sin firma. Las tres llevan ahora **control negativo**. 2026-09-30, macOS arm64 |
| Reparto de la suite | **E2** | unit 751 · contract 96 · selftest 97 · adversarial 854 = **1798**, según el cargador de `unittest`. Censo estructural mediante `python3 scripts/check_mediciones.py`, 2026-11-20; independiente de máquina y distinto del denominador de una corrida histórica. |
| **Hay 2 defectos abiertos, y están escritos** | **E4** | `tests/adversarial/test_brechas_de_assurance.py` — seis brechas medidas el 2026-09-25, cada una con su reproducción. Quedan **2** con `@unittest.expectedFailure` (las dos de G6, principal de cada transición): se cerraron **R-02** (C-02), **R-03** (admisión), **R-05** (contrato de admisión versionado y `orden-sin-comando`, 2026-11-19), **R-06** (G5 en su mitad detectable: lo denegado que ocurre igual queda como `efecto/contradiccion`, 2026-11-19; ver `docs/assurance/REMEDIATION-LOG.md` §R-05 y §R-06), las **dos de R-01** (resolución de efectos) y **R-04** (identidad de objeto, **con una retractación de alcance del 2026-09-30**: la identidad atestigua en todas las plataformas, pero **distinguir** una sustitución que reúsa el inodo es `NOT_APPLICABLE` en ext4 — se midió sólo en APFS y se afirmó para todas; ver `docs/assurance/REMEDIATION-LOG.md` §R-04 · RETRACTACIÓN), y sus reproducciones siguen ahí como regresión permanente, sin el decorador y con las mismas cargas. No rompen la corrida y **el día que alguien las cierre, `unittest` lo reporta como `unexpectedSuccess` y `tests/runner.py` invalida la corrida**: el arreglo no puede pasar inadvertido. Verde aquí no significa «sin defectos conocidos» |
| **Estas cifras siguen dando eso** | **E3** | `python3 scripts/check_mediciones.py` compara la tabla con el árbol: censo de la suite, controles del preflight y, desde el 2026-11-20, puertas, roles, fases y adapters (la fila decía «5 adapters» desde el 2026-10-03 cuando eran 6, y no lo vigilaba nadie). Se añadió el 2026-09-25 porque las cifras llevaban cinco commits desfasadas **con fecha del día**. Lo ejecuta el preflight; en CI, ver la fila de Linux |
| La suite pasa en **Linux** y en **Python 3.10**, el mínimo declarado | **E4 · histórico** | GitHub Actions, corrida [36186362072](https://github.com/osvalois/refuto/actions/runs/36186362072) sobre `cc7278a` (PR [#6](https://github.com/osvalois/refuto/pull/6)), `ubuntu-latest`, matriz 3.10 y 3.13, 5 trabajos en verde, 2026-09-25. **Hoy no cubre el árbol:** el espejo de GitHub se quedó en `48cdf36` (2026-11-01), 55 commits por detrás, y GitLab no tiene CI (no hay `.gitlab-ci.yml`). Ningún commit de FASE-D ha pasado por Linux ni por 3.10: `NOT_RUN` |
| El preflight | **E4 · FAIL** | Histórico: `python3 scripts/preflight.py` → **PASS, 15 controles**, 2026-09-25. Medido el 2026-11-20 en macOS arm64: 14 en verde y **`gitleaks` en rojo**. Los 3 hallazgos están en una rama local ajena que no se publica; sobre lo que se empuja (`gitlab/main..HEAD`), 0. Mientras esa rama siga en el clon, el preflight no queda verde sin saltarlo |
| La regla de validez de concordia se **consume**, y refuto **diverge en una sonda de once** | **E4 · histórico** | 2026-09-30, macOS arm64: `HICON_BIN=…/hicon python3 -m unittest tests.contract.test_regla_validez_conformidad` → 7 pruebas, diferencial contra el binario Rust de verdad. refuto rechaza **más** que `ed25519-dalek` en `05-noncanonical-y-encoding-admitted`, y lo reporta como divergencia, nunca como «firma inválida». **El 2026-11-20 no había `hicon` en la máquina de medición: las 7 quedaron `NOT_RUN`**, nunca aprobadas por omisión |
| El cliente MCP de refuto interroga a su propio servidor | **E3** | `tests/adversarial/test_mcp_server.py::TestElClientePropioLoInterroga` — `server/discover`, las dos revisiones de protocolo, la identidad y las 7 herramientas |
| 13 puertas · 22 roles · 13 fases · 6 adapters | **E2 · E3** | `gates/base.py::GATES`, `roles/registry.json`, `core.lifecycle.PHASES`, `adapters/registry.py` (`kiro`, `claude`, `gemini`, `opencode`, `codex`, `aidlc`). Vigilado por `check_mediciones` desde el 2026-11-20 |
| Sin dependencias de terceros | **E2** | `python3 scripts/check_stdlib_only.py`, 2026-11-20 |
| `Result` no se construye `PASS` con hallazgos | **E3** | `tests/contract/test_result_contract.py` |
| Un adapter sin política no puede devolver `unenforceable: []` | **E3** | `tests/contract/test_result_contract.py` |
| Los tres invariantes del lock | **E3** | `tests/adversarial/test_attacks.py` |
| El guardián bloquea la escritura sobre el juez, con Claude Code y con Kiro | **E4**, n=1 · histórico | 2026-08-27, macOS arm64, `claude 2.1.247` y `kiro 2.20.0`, dentro de los runtimes. Ver [`docs/validation/informe.md`](docs/validation/informe.md). El 2026-11-20 se repitió **por el lanzador real** en dos espacios con el motor `ccdcf6c` y cargas de forma Claude: deny sobre `.harness/policy.json`, allow sobre `ls` (E4, fuera del runtime) |
| Un agente real escribió una prueba que pasa, bajo puertas | **E4**, n=1 | 2026-08-27, `claude 2.1.247`, fase `TEST`. Ver [`docs/examples/end-to-end-run.md`](docs/examples/end-to-end-run.md) |
| **G-POLICY juzga lo que se aplica**: la política efectiva (`extends` resuelto), el lanzador real byte a byte, y el guardián de cada agente usado o exigido | **E3 · E4** | `tests/unit/test_g_policy_lanzador.py` (10, cada una con control negativo). PASS sobre dos espacios reales el 2026-11-20; sobre este repositorio detectó un lanzador del 2026-09-22 que no reenviaba `--post` |
| El motor que juzga se prueba a sí mismo antes de activarse | **E4** | `refuto engine publish --commit ccdcf6c`, 2026-11-20: 1795 pruebas en copia aislada, OK; `engine_digest e817ac43…`. Vuelta atrás con `engine use` |
| **Puertos de evidencia y memoria** (ADR-0025): checkpoint in-toto/DSSE con integridad y autoría por separado; memoria por proveedor declarado, como dato, con rastro y cuarentena | **E3 · E4** | `tests/adversarial/test_puertos_evidencia_memoria.py` (50; doce guardas portantes). Sobre un diario real de más de 200 000 eventos: integridad PASS, autoría BLOCKED. Contra un puente MCP de memoria real con la identidad deshabilitada: `INCONCLUSIVE`, registrado |

Y lo que **no** está probado, con su estado:

| Sujeto | Estado | Por qué |
|---|---|---|
| Ejecución en **Windows** | `NOT_RUN` | los arreglos de portabilidad existen y se midieron en una rama aislada; sobre este árbol no se han ejecutado. 1 prueba queda omitida en macOS por ser sólo de Windows |
| **`I6`: el agente no puede escribir al juez** | `NOT_PROVEN` | no es demostrable en esta frontera: el efecto de una orden no es computable y el agente corre con el uid del operador. Se afirma `I6'` en su lugar — ver [`SECURITY.md`](SECURITY.md) |
| **Truncar la cola del diario** | `NOT_PROVEN` | la cadena sola no lo ve. Desde el 2026-11-20 existe el mecanismo: un checkpoint (`refuto evidence --attest`) **guardado fuera del árbol** lo detecta (E3). Falta un sitio donde publicarlo que el operador no controle |
| **Cobertura declarada en las 13 puertas** | **parcial · 7 de 13** | medido el 2026-11-20 con `run_all` sobre este repositorio: las 3 que dan PASS la declaran; las 6 que no la declaran están en BLOCKED o NOT_APPLICABLE, que no aprueban. [`docs/remediation/gates-cobertura.patch`](docs/remediation/gates-cobertura.patch) ya no aplica: está desfasado |
| `codex` dentro de su runtime | `NOT_RUN` | el guardián **decide bien** con cargas sintéticas de su forma medida (`rm -rf /`, escribir `.harness/policy.json`, leer credenciales, `git push --force`: denegados; JSON roto: bloqueado; **E4**, 2026-11-19). Falta que una persona apruebe el gancho en `/hooks` y observar el bloqueo dentro de Codex |
| `antigravity` en ejecución real | `NOT_RUN` | el dialecto se derivó de la documentación embebida del binario (leída el 2026-09-21; contrato 2.32 medido el 2026-11-19); no se observó una decisión suya en vivo |
| `opencode` dentro de su runtime | `NOT_RUN` | el plugin generado falla cerrado ante error, timeout o salida ≠ 0 (leído en el código), y 12 invocaciones concurrentes destructivas dieron las 12 bloqueo (**E4**, 2026-11-19); no se ha cargado dentro de OpenCode. `gemini`: retirado, sin enganche |
| Ciclo completo de las 13 fases | `NOT_RUN` | se ejecutó `TEST` |
| **Una carga vacía al guardián** (stdin sin bytes) | **`FAIL`** abierto | sale `allow` sin decisión (H-D01, medido el 2026-11-19 con Codex y OpenCode). Antes de corregirlo hay que capturar las cargas reales de cada runtime |
| **Qué agente hizo qué** | `NOT_RUN` | `role` vacío en el 100 % de los eventos de los dos diarios medidos el 2026-11-20; sin identidad de agente no hay atribución |
| **Autoría de un checkpoint** | `BLOCKED` | refuto verifica Ed25519 y no firma; la custodia de clave no está decidida (FASE-D, B5) |
| `chat` con `codex` u `opencode` | `NOT_RUN` | ya tienen guardián enganchable, pero `core/session.py::GUARDABLE` sólo abre claude, kiro y antigravity |

## Consumirlo desde un agente: `refuto mcp-serve`

Toda orden migrada emite `harness.envelope/v1` con `--json` —estado de los seis, código de
salida **derivado** del estado, procedencia, y `next` con qué hacer, por qué y de quién es el
turno (`persona` · `maquina` · `agente`)—. Y esa misma respuesta se sirve por MCP stdio:

```json
{ "mcpServers": {
    "refuto": { "command": "python3",
                "args": ["/ruta/a/refuto/refuto.py", "mcp-serve"] } } }
```

Siete herramientas: `refuto_doctor`, `refuto_status`, `refuto_verify`, `refuto_probe`,
`refuto_mcp_check`, `refuto_inventory`, `refuto_upgrade_plan`. Habla `server/discover`
(2026-07-28) y cae a `initialize` (2025-06-18), igual que el cliente de refuto — que es el que
lo verifica en la suite.

**Tres cosas que esta superficie no hace, y son contrato probado:**

- **No ejecuta órdenes arbitrarias.** El `argv` sale de una tabla fija; el modelo sólo aporta una
  ruta de espacio y booleanos, validados uno a uno. No hay concatenación de cadenas.
- **No escribe lo que gobierna.** Ni `--apply`, ni `--force`, ni `wire`/`unwire`, ni `install`.
  `upgrade` se expone sólo como **plan**. Un agente que pudiera actualizar su propio arnés o
  recablear su propio guardián sería otra vez juez de sí mismo. `verify` sí emite evidencia, que
  es su función: un diario de sólo añadir y encadenado — emitir una verificación no es
  falsificarla.
- **No gasta dinero.** `--deep` no se expone: el sondeo profundo envía un prompt de pago y su
  coste no está medido.

Un servidor **stdio** corre en la máquina de quien lo usa, así que no hay nada que alojar ni que
pagar, y no tiene superficie entrante: no escucha, lo arranca el cliente. Un servidor remoto
tendría además que exponer el diario y la política, que es exactamente lo que el modelo de
confianza protege. La decisión y sus alternativas, en
[ADR-0015](docs/decisions/ADR-0015-un-vocabulario-tres-consumidores.md).

## Qué no es

No es un orquestador de prompts ni un marco de agentes. No sustituye a la revisión humana ni a la
rama protegida: los declara como la capa que el agente no puede tocar. Y no detecta inyección de
prompt por patrones — limita lo que el agente puede hacer si la obedece.

## Documentación

| | |
|---|---|
| [`INSTALL.md`](INSTALL.md) | instalar en una máquina limpia y comprobar que quedó bien |
| [`docs/estado-del-proyecto.md`](docs/estado-del-proyecto.md) | qué está probado, a qué nivel, y los riesgos abiertos |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | qué es núcleo, qué es adapter y por qué |
| [`OPERATIONS.md`](OPERATIONS.md) | gobernar un espacio, ejecutar, actualizar, diagnosticar |
| [`TROUBLESHOOTING.md`](TROUBLESHOOTING.md) | fallos observados, con su fecha, su causa y su arreglo |
| [`SECURITY.md`](SECURITY.md) | modelo de amenaza, pruebas adversariales y cómo reportar |
| [`MIGRATION.md`](MIGRATION.md) | adoptarlo sobre un conjunto de repositorios que ya funciona |
| [`SUPPORT_MATRIX.md`](SUPPORT_MATRIX.md) | salida de ejemplo de `refuto docs`, fechada |
| [`docs/lifecycle/`](docs/lifecycle/) | las 13 fases, con entrada, salida y revisión humana |
| [`docs/agents/`](docs/agents/) | los 22 roles, sus contratos y cómo se elige el runtime |
| [`docs/decisions/`](docs/decisions/) | 25 ADRs, cada uno con qué lo haría cambiar |
| [`docs/architecture/HERENCIA-REFUTO-CLIENTE-PROYECTO.md`](docs/architecture/HERENCIA-REFUTO-CLIENTE-PROYECTO.md) | la cadena `refuto → cliente → proyecto`, sus reglas de monotonía y lo que aún no resuelve |
| [`examples/tres-capas/`](examples/tres-capas/) | la misma cadena en tres directorios, validada con el guardián real |
| [`docs/research/`](docs/research/) | investigación primaria, con fechas y versiones |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | cómo extenderlo sin romperlo |

## Idioma

La documentación y la prosa del código están en **español**. Los identificadores, las rutas, las
salidas de comando y el vocabulario técnico establecido (`PASS`, `commit`, `stdio`) van en
inglés. No hay traducción al inglés todavía.

## Nombres

El producto es `refuto`. «Harness» aparece como **nombre común** para el concepto de arnés de
gobierno, nunca como nombre del producto. Se conservan sin renombrar, porque son contrato con
espacios ya instalados: el directorio `.harness/`, las variables `HARNESS_*`, los identificadores
de esquema `harness.*/v1` y el prefijo `harness-guard` con el que el guardián firma sus mensajes.

## Dónde encaja en TELHAR

`refuto` es la capa de **gobierno y evidencia** del ecosistema; no hace el trabajo de los demás.

| Pieza | Qué hace | Estado medido, 2026-11-19 |
|---|---|---|
| **refuto** | política, guardián, puertas, diario | motor activo; suite completa en verde (**E3**, ver «Qué está probado») |
| **Mnḗmē** | memoria persistente, consultada por un puente MCP de sólo lectura | fuera de este repositorio |
| **Vestigium** | custodia y firma de evidencia | `BLOCKED`: sin ADR de custodia ni prueba de concepto. Una firma válida prueba integridad contra una clave, **no** que el productor estuviera autorizado |

**Integración agnóstica (ADR-0025).** refuto no se ata a un sistema de memoria ni de evidencia:
expone dos puertos. `refuto evidence --attest` emite un checkpoint del diario como in-toto
Statement en DSSE, y `--verify-attestation` lo verifica contra el diario actual (integridad y
autoría por separado; sin firma, la autoría es `BLOCKED`). `refuto memory recall --provider P`
consulta cualquier servidor MCP declarado en el manifiesto (`memory.providers`), entrega cada
recuerdo como **dato** con su procedencia (lo que el proveedor no da queda `UNKNOWN`) y deja la
consulta en el diario como huella, no como texto. Investigación de respaldo:
[`docs/research/2026-11-20-evidencia-y-memoria.md`](docs/research/2026-11-20-evidencia-y-memoria.md).

La fase en curso, **FASE-D** (aseguramiento, integración y deuda de confianza), está en
[`docs/FASE-D.md`](docs/FASE-D.md): lo que se midió, lo que sigue abierto y lo que sólo una persona
puede dar. Los pasos humanos tienen guion: `experimental/fase_d_pendientes.py`.

## Identidad

La marca es la de TELHAR: un gato geométrico en `navy` cuyos bigotes en `mint` significan **estado
activo**. Aquí ese bigote es el guardián enganchado. La paleta es `navy #131A2B`, `canvas #F9F9F8`,
`mint #A8DCCB`, `mintDark #517F77` y `gold #C7995B`; en los diagramas, `mint` es lo que se permite
o se demostró y `gold`, lo que se pregunta o se niega. Los activos oficiales no se editan: ver
[`assets/brand/PROCEDENCIA.md`](assets/brand/PROCEDENCIA.md).

<p align="center"><img src="assets/brand/catmark-active.svg" alt="Signo de TELHAR en estado activo" width="120"></p>

## Estado

Versión en `VERSION`. **No hay ninguna etiqueta de git publicada todavía**, así que lo que un
`clone` obtenga puede no coincidir con lo que el `CHANGELOG` describe: compruebe `VERSION` en su
copia. Ver [`docs/estado-del-proyecto.md`](docs/estado-del-proyecto.md).
