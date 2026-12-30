# Registro de cambios

**Aviso sobre las versiones.** A fecha de **2026-09-22** este repositorio **no tiene ninguna
etiqueta de git publicada**. Los números de abajo describen trabajo real, no publicaciones: lo que
un `clone` obtenga puede no coincidir con lo que aquí se lee. Compruebe `VERSION` en su copia
antes de citar una versión.

Las cifras de este documento llevan comando, fecha y máquina, o no están. Donde una medición
histórica no las conservó, se dice.

---

## Sin número de versión · 2026-12-30 · un informe de Trivy sin nada que analizar es válido

- **Defecto:** Trivy omite `Results` cuando el espacio no tiene dependencias. `G-SECURITY` lo tomaba por informe roto y
  salía `NOT_EXECUTABLE`. Ahora lo acepta y dice «informe sin resultados»; `Results: null` sigue sin valer.
- **CI:** el espacio de ejemplo instala el guardián de Kiro antes de verificar. Sin él, `G-POLICY` estaba en rojo.

## Sin número de versión · 2026-12-30 · una orden dentro de un bloque es la misma orden

- **Agujero:** `for`, `while`, `if`, `case`, `( )`, `{ }`, `!` y las funciones atravesaban todas las reglas de orden:
  `for i in 1; do git push --force; done` salía ALLOW y `git push --force`, DENY. `_segmentos` y `core.effects` miran
  ahora la orden sin la sintaxis de bloque que la rodea.
- **Defecto:** las rutas relativas de una orden se resolvían desde la raíz del espacio y no desde la carpeta de la
  sesión. Desde `ai/repo`, `echo x > evidence/a` se rechazaba y `echo x > ../../contracts/schemas/a.json` pasaba.
- **Coste:** sobre 335 órdenes reales con bloques, elegidas al azar, frenadas 29,6 % → 30,4 %.
- **Sigue abierto:** un guion escrito a fichero, `python3 -c`, `eval`, `$( )` anidados y `cd` dentro de la propia orden.

## Sin número de versión · 2026-12-29 · el gancho de Claude Code cierra ante un fallo

- **Agujero:** si el gancho preventivo salía con un código distinto de 0 o 2, o agotaba sus 30 s, Claude Code
  **ejecutaba la orden**. Medido con órdenes reales en Claude Code 2.1.358 (macOS arm64): código 1 → se ejecuta; plazo
  agotado → se ejecuta; con `"onFailure": "block"`, las dos se bloquean y un gancho correcto sigue dejando pasar. Código 1
  con `onFailure` también se bloquea en 2.1.316. `wire_claude` y `wire_claude_repos` lo escriben, y una instalación sin él
  deja de contar como `already`. Los demás runtimes no se midieron (`NOT_RUN`).

## Sin número de versión · 2026-12-23 · el guardián deja de preguntar lo que la orden ya dice

Mediciones sobre el diario de un espacio real (229 052 decisiones, 2026-08-30 → 2026-12-23),
reproducidas con el motor anterior y con este y la política de ese espacio; macOS arm64,
Python 3.15.

- **Defecto (falsa certeza):** con edición en sitio, la EXPRESIÓN de `sed`/`perl`/`awk` se
  tomaba por fichero escrito y salía `RESUELTO` —`sed -i '' -e '/^#/d' README.md` «escribía» en
  `/^#/d`, fuera del espacio, y se denegaba—. `core.effects._en_sitio` aplica la gramática de
  opciones de cada programa. Reproducción sobre 1295 órdenes en sitio: deny→allow 207,
  ask→allow 144, allow→ask 8, sin cambio 879, escrituras reales perdidas 0. Pruebas:
  `test_efectos_en_sitio.py` (8).
- **Agujero:** `perl -pi` no se reconocía como edición en sitio (sólo `-i` en cabeza), así que
  `perl -pi -e … .harness/…` se PERMITÍA. Ahora se deniega (1 orden del diario, allow→deny).
- **Fricción:** `D=/x; echo > $D/f` y `B=/x.py; python3 $B` preguntaban a una persona aunque el
  valor esté en la orden: 3592 de 5613 consultas `*-sin-resolver`. `sustituir_constantes`
  propaga una asignación literal única, incondicional y anterior al uso; con `eval`, `source`,
  `read`, `IFS`, bucles o subshells no propaga nada. Los patrones se comparan contra la orden
  resuelta Y la original, así que `G=git; $G push --force` ahora casa su rechazo. Pruebas:
  `test_constantes_literales.py` (11). Las pruebas de R-01 usaban `D=gates/base.py; echo > $D`
  como ejemplo de destino desconocido, premisa que dejó de ser cierta; ahora usan una variable
  del entorno, que sí lo es.
- **Arranque:** una nota de memoria con otra cabecera (`name/description/type`) lanzaba
  `TypeError` y `chat` no abría. La capa sale del directorio y la clave de `name` o del fichero.
- **Instrumento:** `check_wiring` y `test_portabilidad` recorrían los worktrees anidados
  (`.worktrees/<rama>/`) como si fueran este árbol; `git ls-files --ignored` no desciende a un
  repositorio anidado. Ahora se excluye todo lo que vive bajo un directorio con su propio `.git`.

---

## Sin número de versión · 2026-12-15 · `memory remember` ya no ignora el proveedor

- **Defecto de frontera:** `refuto memory remember --provider P` escribía en la memoria **local** y
  salía 0. `--provider` sólo lo leía `recall`, así que quien creía escribir en un proveedor
  externo escribía en otro sitio y recibía un verde. Ahora cualquier proveedor que no sea `local`
  sale `BLOCKED` (código 2) y no escribe nada (ADR-0025). Pruebas:
  `TestRememberNoIgnoraElProveedor` (2).
- **Especificación (sin implementar):** `docs/superpowers/specs/2026-12-15-memoria-de-proyecto-por-el-puerto-design.md`
  define cómo se consulta la memoria de proyecto de TELHAR por el puerto. La identidad y el
  transporte HTTP/OAuth se quedan en TELHAR, como adaptador stdio; refuto mapea, marca como dato y
  deja huella. Los criterios A1–A5 están en `NOT_RUN`.

---

## Sin número de versión · 2026-11-19/20 · FASE-D: la política por el camino real, y dos puertos agnósticos

Cambios fusionados en `main` por los MR !21 (`cca2321`) y !22 (`ccdcf6c`). `VERSION` no se movió:
asignar número es una decisión de publicación, no de este registro. Mediciones en macOS arm64,
Python 3.15.2.

**G-POLICY juzga la política que se aplica, por el camino que ejecutan los ganchos.**
- Carga la política con `Policy.load` (resuelve `extends`), no con `from_dict`: la puerta juzgaba otra política.
- Ejecuta el lanzador `.harness/bin/guard` y no `-m core.guard` del árbol, y exige que una escritura legítima pase: un lanzador sin motor «bloquea» todo y eso no es gobernar.
- Audita el guardián de cada agente en uso **o exigido** por el manifiesto.
- Exige que el lanzador sea byte a byte el que genera `core.launcher`: un guion que imitaba la sonda aprobaba.
- La sonda deniega una ruta protegida **inexistente**: antes dejaba la huella de `policy.json` en el diario y fabricaba contradicciones.
- Efecto medido: el lanzador del propio repositorio era del 2026-09-22 y no reenviaba `--post`. La puerta lo detectó y se reenganchó.

**Puertos de evidencia y memoria (ADR-0025).**
- `refuto evidence --attest` emite un checkpoint del diario (cabeza y tamaño) como in-toto Statement v1 en DSSE. `--verify-attestation` comprueba las firmas sobre los bytes antes de interpretar el payload, con claves que aporta el verificador (`--trusted-key`), y comprueba la integridad contra el diario actual. Sin firma, la autoría es `BLOCKED`.
- `refuto memory recall --provider P` consulta la memoria local o cualquier servidor MCP declarado en `memory.providers`. Lo no declarado queda `UNKNOWN`; los recuerdos se entregan como dato; cada consulta deja en el diario la huella de la consulta y la de cada resultado, no su texto. `memory providers` lista las capacidades.
- `refuto memory remember --origen` escribe por el puerto: los orígenes `herramienta`, `externo` y `modelo` entran en cuarentena, y una reescritura sin origen confiable no los saca de ella.
- `core/mcp.py`: admite notificaciones sin `id`, escribe a stdin en un hilo con plazo (un servidor que no leía colgaba la llamada) y acota la línea de respuesta a 8 MiB (una línea sin fin agotaba la memoria).

**Defectos encontrados al medir con datos reales.**
- El primer verificador partía el diario con `splitlines()`, que corta en U+2028/U+2029. Sobre un diario real de más de 200 000 eventos daba un FAIL falso de «diario reescrito». El framing es sólo `\n`.
- Un sobre vacío verificaba como `NOT_APPLICABLE` y salía con 0: ahora es FAIL.

**Pruebas.** Suite: 1795 descubiertas, PASS=1781, FAIL=0, XFAIL=2, SKIP=12 (`675addd`). 50 pruebas adversariales nuevas en `tests/adversarial/test_puertos_evidencia_memoria.py` y 10 en `tests/unit/test_g_policy_lanzador.py`. Doce guardas comprobadas portantes neutralizándolas en memoria. Dos revisiones independientes: la de G-POLICY encontró 3 aprobados indebidos y la de los puertos, 4 fallos altos y 6 medios; todos están corregidos con su prueba.

**README.** Identidad visual de TELHAR (activos oficiales sin editar, `assets/brand/PROCEDENCIA.md`), tabla de runtimes remedida, y la divergencia `wire`/`chat` declarada.

**Abierto.** La custodia de clave (B5), la identidad de agente (`role` vacío en el 100 % de los eventos medidos), H-D01, Codex y OpenCode dentro de su runtime, y el puente DSSE→COSE para SCITT.

---

## 0.8.4 — *sin publicar* · el control de secretos medía el clon, no el repositorio

Medido el **2026-10-31**, macOS 25.4.0, al intentar publicar la rama de 0.8.3. El `pre-push`
retuvo el empujón con `gitleaks → FAIL: leaks found: 1`. El secreto es **real** y **no es de
este repositorio**: un JWT en `infra/load/helpers.js`, en un commit de importación inicial de
mayo, perteneciente a otro proyecto cuyas refs vivían en el mismo clon como segundo remoto.

`gitleaks detect --source <ruta>` recorre por defecto `--all --full-history`, y `--all`
incluye `refs/remotes/*`. El control decía «un secreto en el árbol» y respondía «un secreto en
algún objeto de este clon»:

| sujeto | commits alcanzables | fugas |
|---|---|---|
| `HEAD` — lo que el empujón publicaría | 20 | **0** |
| `gitlab/main` | 11 | **0** |
| ramas locales (`--branches --tags`) | 50 | **0** |
| todas las refs (`--all`, lo que medía) | 241 | 1, de otro proyecto |

Quien recibía ese rojo no podía cerrarlo desde aquí. Un control que no se puede cerrar se acaba
saltando —el propio preflight ofrece `HARNESS_SIN_PREFLIGHT=1`, que apaga los quince—, y
entonces no protege de nada.

**El acotamiento es `HEAD --branches --tags`, y el `HEAD` no es decorativo.** Acotar sólo con
`--branches --tags` parecía más limpio y es una trampa: `actions/checkout` deja un **HEAD
desprendido** en los eventos `pull_request`, sin ninguna rama local. Medido sobre un
repositorio con un secreto en su único commit, en HEAD desprendido:

```
--log-opts "--branches --tags"        →  scanned ~0 bytes   ·  no leaks found   (rc=0)
--log-opts "HEAD --branches --tags"   →  scanned ~37 bytes  ·  leaks found: 1   (rc=1)
```

Una puerta de seguridad verde **porque no mira nada**, justo en el único sitio donde corre
sobre código de terceros. Es la regla que este proyecto aplica a todo lo demás —un ámbito vacío
nunca aprueba— y la habría roto el propio arreglo.

Vigilado por cinco pruebas en `tests/unit/test_preflight_criterio.py`, con sus dos controles:
sin acotar, el secreto ajeno **sí** retiene el empujón (si deja de hacerlo, la prueba del
acotamiento no mide nada); y un secreto **propio**, alcanzable desde `HEAD`, lo sigue
reteniendo (acotar el sujeto no puede degenerar en apagar el control).

**No se afirma** que el JWT de ese otro proyecto esté resuelto. Sigue en su historial y se
arregla rotándolo, que es turno de una persona; lo que cambia es que ya no retiene un empujón
sobre el que nadie puede actuar.

Además, `tests/adversarial/test_sobre_apply_patch.py` usaba como ejemplo de referencia
correcta a un secreto dos identificadores que nombran a un proveedor concreto. Lo detectó el
control `nombres-de-producto` del mismo preflight, antes de publicar: en un repositorio
público, enumerar de qué servicios hay credenciales es casi tan útil para quien busca como el
valor, y la selección delata — nombrar uno dice que alguien lo tenía delante. Pasan a
`MI_SERVICIO_API_KEY`.

Y el control volvió a disparar sobre **este mismo párrafo**, que en su primera versión citaba
el identificador para explicar que lo quitaba. La excepción razonada —«lo nombro justo para
decir que lo retiro»— publica exactamente lo mismo. Se corrigió el texto; no se añadió
`CHANGELOG.md` a `_MARCAS_PERMITIDAS`, que es como un control se desarma: un fichero cada vez,
siempre con un buen motivo.

### Y lo que encontró CI, que el verde local no podía descartar

`tests/adversarial/test_autoridad_por_raiz.py::TestD_TravesiaNoEscapa` afirmaba la regla
`fuera-del-espacio` para los cuatro vectores de travesía de `test_salir_del_espacio`. Pasaba en macOS y **cayó en
los dos trabajos de Linux** (3.10 y 3.13), 1613/1614, con
`AssertionError: 'fuera-del-espacio' != '/etc/**'`.

El vector `a/../../../etc/hosts` sube **dos** niveles netos —el `a/` cancela uno de los tres
`..`—, y dónde aterriza eso no lo decide la política: lo decide dónde el sistema pone sus
directorios temporales. En Linux el espacio cuelga tan arriba que la escritura llega a
`/etc/hosts`, y desde `external_never` la deniega `/etc/**`, que es la regla más específica.
En macOS el mismo `..` se queda dentro de `/private/var/folders/…` y nunca alcanza `/etc`.

El veredicto —`DENY`— era idéntico en ambos; lo que cambiaba era cuál de las dos protecciones
lo explicaba. La expectativa pasa a **derivarse en ejecución** de dónde aterriza de verdad la
ruta, en vez de admitir cualquiera de las dos reglas: una aserción que acepta dos respuestas
deja de distinguir «aterrizó donde creo» de «aterrizó en otro sitio», que es exactamente lo
que este vector mide.

Es el mismo modo de fallo que [`R-04`](docs/decisions/) ya documentó —una propiedad medida en
un solo sistema de archivos— y la razón de que la matriz de CI no sea decorativa.

---

## 0.8.3 — *sin publicar* · el sobre de `apply_patch` se leía como órdenes de consola

Medido el **2026-10-31** contra el guardián vivo del espacio `telhar`, a partir de su diario de
evidencia. Dos defectos opuestos en el mismo canal, y el canal **no tenía ninguna prueba**: es
por eso que sobrevivieron los dos.

Codex envía `apply_patch` con el sobre entero —directivas y contenido del fichero— en
`tool_input.command`, y `evaluate` se lo pasaba a `decide_command`.

**Ruido que bloquea.** Un fichero de pruebas de TypeScript que levanta dos servidores HTTP en
loopback:

```ts
const base = `http://127.0.0.1:${(trap.address()).port}`;
```

```
ask  regla=programa-sin-resolver
     «el nombre del programa se construye en tiempo de ejecución
      («http://127.0.0.1:${(trap.address()).port»)»
```

y en Codex ese `ask` viaja como `deny`, así que el parche no se aplicó. El mismo evento registró
`escrituras_probadas: ["=", "new", "resolve", "s.close", "server.listen", "trap.listen", "{"]` —
tokens de TypeScript tomados por nombres de programa y por destinos de redirección, cada uno
comparado contra las rutas protegidas. **Ninguno casó por suerte, no por diseño**: un fichero
fuente que contuviera la cadena correcta habría producido un rechazo con un motivo falso.

Es el mismo eje que el documento aquí citado de 0.6.x, un canal más allá: un control debe saltar
con la ACCIÓN, no con el TEXTO.

**Silencio que deja pasar.** `block_secret_content` se aplica en `decide_write`, que recibe
`fact["content"]`. `apply_patch` no trae `tool_input.content` —su contenido viaja dentro del
sobre, igual que sus rutas—, así que el control existía, se ejecutaba, y en este canal no miraba
nada:

```
Write        src/config.ts     const k = "AKIA…"   →  deny
apply_patch  (mismo fichero)  +const k = "AKIA…"   →  ALLOW
```

Es el mismo defecto que `_rutas_apply_patch` cerró para las rutas, un campo más allá.

**El arreglo es un solo movimiento:** tratar el sobre como lo que es. No se pasa a
`decide_command` —no es una orden—, y sus líneas añadidas se extraen con
`_contenido_apply_patch` y viajan a `decide_write` junto con sus rutas. No se retira ninguna
comprobación: lo que se retira es un análisis que no era aplicable. Sólo cuentan las líneas `+`,
porque contar las `-` haría que **quitar** una credencial del código se rechazara por contener
una credencial.

`tests/adversarial/test_sobre_apply_patch.py`, 15 pruebas, con las dos mitades juntas a
propósito: sin la segunda, la primera se satisface desactivando el control.

**Y una regresión propia, cazada por la suite.** Al hacer que `decide_command` reciba `runtime`,
`evaluate` lo leía con `fact["runtime"]`. `core/protocol.py` construye el hecho **a mano** para
responder `policy/decide` por MCP y no lo traía, así que el servidor devolvía «Internal server
error: 'runtime'» a toda consulta con orden. Se lee con `.get` —vacío es el defecto estricto— y
la consulta MCP puede ahora declarar su `runtime`. La cazó `tests/contract`, que ejerce el
servidor de verdad; ninguna prueba unitaria la habría visto.

**El artefacto de Codex dejaba creer que configuraba algo.** `.codex/harness-policy.json` lleva
`sandbox_mode` y `approval_policy`, y su `_nota` sólo desmentía la lista de órdenes — así que por
omisión se leía que esos dos campos sí se aplicaban. Medido: **no se aplican**. El nombre del
fichero no aparece en el binario de Codex 0.166.0 y no se referencia desde `~/.codex/config.toml`;
se aplican en la invocación (`--sandbox`, `--ask-for-approval`). El fichero generado lo dice ahora
en su primera clave, con la orden que sí los aplica y la que lo comprueba. Ojo con
`trust_level = "trusted"` en `config.toml`: **no** equivale a esas dos banderas.

## 0.8.2 — *sin publicar* · la concesión no alcanzaba al canal que la necesitaba

Medido el **2026-10-31** sobre el espacio `telhar`, a raíz de una sesión de Codex que no podía
publicar ni pidiéndolo.

**`privilege_grants` no levantaba `command_ask`.** `core.grants.buscar` se consultaba sólo dentro
del bucle de `command_deny` y en el bloque de elevación no nombrada. El bucle de `command_ask` no
preguntaba nunca. Como `git push:*` y `glab mr:*` son `command_ask`, **ninguna concesión podía
autorizarlos** — comprobado añadiendo a la política real una concesión que nombraba la orden:

```
[sin concesión] git push -u origin fix/…   →  ask   regla=git push:*
[con concesión] git push -u origin fix/…   →  ask   regla=git push:*
```

En Claude Code el defecto quedaba tapado: `ask` pregunta y una persona aprueba. En Codex no.
Medido contra el binario de Codex 0.166.0, no contra su documentación:

```
PreToolUse hook returned unsupported permissionDecision:ask
PreToolUse hook returned unsupported permissionDecision:allow
```

Su `PreToolUse` implementa `deny` y nada más, así que `ask` viaja como `deny` (`core/dialect.py`
ya lo declaraba). Resultado: desde Codex, publicar no tenía **ningún** camino declarado — ni
ejecutar, ni pedirlo. Un control que no ofrece camino legítimo se rodea, que es el argumento con
el que nace `core/grants.py`.

Y la pieza que `core/dialect.py` nombraba como pendiente —el evento `PermissionRequest` de
Codex— **no arregla esto**: ese evento se dispara cuando Codex ya decidió preguntar, así que un
gancho puede auto-responder su pregunta, no provocarla. Implementarlo no le devuelve a refuto la
capacidad de pedir una decisión humana desde `PreToolUse`; esa capacidad no existe en Codex hoy.

**Dos campos nuevos, los dos obligatorios**, porque abrir el canal sin ellos habría cambiado dos
cosas que nadie pidió. No tienen valor por omisión: una lista vacía no concede, igual que `roles`
o `hosts`.

- **`runtimes`** — los runtimes no tienen el mismo repertorio de respuestas, así que la misma
  concesión no significa lo mismo en todos. En Codex le devuelve a la publicación un camino que
  no tenía; en Claude Code le **quita** la pregunta que allí sí funcionaba. Sin este campo,
  arreglar un runtime degradaba el otro en silencio.
- **`lifts`** — `("ask", "deny")`: qué canal levanta. Lo encontró una prueba adversarial de este
  mismo cambio. Los patrones son `fnmatch` y **no tienen negación**, así que una concesión con
  `commands: ["git push *"]`, escrita para la consulta `git push:*`, levantaba también el rechazo
  `git push --force:*`:

  ```
  allow  git push -u origin rama          ← lo que se quería
  allow  git push --force origin main     ← lo que no
  allow  git push -f origin main
  ```

  «Empuja, pero no forzado» no se puede escribir como patrón. Sin `lifts`, la única forma de dar
  camino a la publicación era abrir de paso el empuje forzado, que es exactamente lo que
  `command_deny` existe para impedir.

`decide_command` recibe `runtime` por parámetro y no por el entorno, al contrario que el rol: el
guardián ya lo tiene en `--runtime` y es el dato con el que serializa la respuesta, así que leerlo
de una variable permitiría que la decisión y su traducción hablaran de runtimes distintos.

**Migración.** Toda concesión existente queda mal formada hasta que declare los dos campos, y una
concesión mal formada no concede nada y se enumera (`problemas_declarados`). Medido el 2026-10-31:
en esta máquina hay **2 concesiones vivas**, las dos en `telhar`, las dos `lifts: ["deny"]` y
`runtimes: ["*"]`.

## 0.8.1 — *sin publicar* · una opción global evadía el emparejamiento, y `find -delete` se aprobaba

Dos huecos medidos el **2026-10-30** contra el guardián vivo de un espacio real, analizando su
diario de evidencia: **97 698 eventos entre 2026-08-30 y 2026-10-30**. Los dos aprobaban órdenes
que las reglas ya escritas decían rechazar o consultar. No los encontró una prueba — ninguna
cubría estas formas.

**Una opción global antes del subcomando rompía el prefijo.** Los patrones (`git push:*`,
`kubectl apply:*`) se comparaban contra la orden cruda y contra su `forma_normalizada`, que
reduce el NOMBRE DEL PROGRAMA. Ninguna de las dos quitaba las opciones globales que van entre el
programa y su subcomando, así que bastaba insertar una para salir del alcance de la regla:

| la regla dice | forma alcanzada | forma que se escapaba |
|---|---|---|
| `deny` | `git reset --hard HEAD~5` | `git -C <ruta> reset --hard HEAD~5` → `allow` |
| `deny` | `git push --force origin main` | `git -C <ruta> push --force origin main` → `allow` |
| `deny` | `git clean -fdx` | `git -C <ruta> clean -fdx` → `allow` |
| `ask` | `git push origin main` | `git -C <ruta> push origin main` → `allow` |
| `ask` | `kubectl apply -f x.yaml` | `kubectl --kubeconfig <ruta> apply …` → `allow` |
| `ask` | `npm publish` | `npm --prefix <ruta> publish` → `allow` |
| `ask` | `docker push img` | `docker --context foo push img` → `allow` |
| `ask` | `terraform apply` | `terraform -chdir=<ruta> apply` → `allow` |
| `ask` | `gh pr create` | `gh --repo o/r pr create` → `allow` |
| `ask` | `glab mr create` | `glab --repo o/r mr create` → `allow` |

**Siete de las ocho clases que la política reserva a una persona**, más tres rechazos. `aws`
resistió sólo porque su patrón lleva comodín y casa en cualquier posición: se salvó por
redacción, no por diseño.

`core/policy.py::_formas_sin_opciones_globales` genera candidatas sin esas opciones y se prueban
junto a las dos que ya había. Es `forma_normalizada` extendida del programa a su subcomando:
comparar contra lo que la orden SIGNIFICA, no contra cómo se escribió. Se calculan una vez por
orden —no por patrón: con 21 rechazos y 8 consultas serían 29 veces lo mismo— y sólo se comparan
contra patrones; **nunca se ejecutan**. Como no se sabe si una opción corta consume el token
siguiente (`-C <ruta>` sí, `-P` no), se generan las dos lecturas y basta que una case: un
guardián que duda entre dos lecturas de una orden peligrosa no se queda con la cómoda.

El riesgo de este arreglo es **sobre**-emparejar, y por eso sólo se exploran tokens que empiezan
por `-` y sólo hasta el primero que no lo hace, con cota de 6 opciones y 8 candidatas. `git log
--grep=push` no genera `git push`: `log` corta ahí.

**`find <ruta> -delete` se aprobaba, dentro y fuera del espacio.** `find` vive en `_LECTORES` y
con una acción declara `NO_RESOLUBLE`, lo cual es correcto: lo que ejecute no se deriva de sus
argumentos. Pero `NO_RESOLUBLE` **aprueba** —en la ventana medida, **12 276 de 13 348**— así que
`find /tmp/x -delete` borraba FUERA del espacio de trabajo. Subir `NO_RESOLUBLE` a consulta no
era viable: es el **53 %** de las decisiones. El arreglo es más preciso: las RAÍCES que `find`
recorre sí se derivan, se declaran escrituras probables, y la protección de rutas —que ya existe
y funciona— se aplica sola. La resolución sigue siendo `NO_RESOLUBLE`, que es la verdad: se sabe
DÓNDE puede escribir, no QUÉ escribirá. Las raíces son los tokens anteriores a la primera opción
(`find <rutas…> <expresión>`), no «los tokens sin guion»: con eso, `-name '*.md'` habría entrado
como ruta.

**Vigilante: `NOT_RUN` en este repositorio.** La verificación fue un banco de **41 casos** que
vive fuera del árbol, con las regresiones de Claude Code y cinco controles negativos
(`git log --grep=push`, `git -C … status`, `git -C … log`, `npm run publicar-docs`,
`echo 'git push'`, todos `allow`): **antes 11 PASS · 30 FALLA; después 41 PASS · 0 FALLA**,
2026-10-30. Ni `_formas_sin_opciones_globales` ni las raíces de `find` tienen hoy una prueba en
`tests/` que caiga si el arreglo se retira — `grep -rIn "git -C" tests/` y `grep -rIn
"_formas_sin_opciones_globales" tests/` no devuelven nada (2026-10-30). La prueba existente
`tests/adversarial/test_resolucion_r01.py:66` sigue verde porque afirma la resolución
`NO_RESOLUBLE`, que no cambió: **pasaba antes del arreglo y pasa después**, así que no lo cubre.
Portarlo al árbol queda abierto.

**Estado del árbol con las tres entradas de arriba dentro**, medido el **2026-10-30**, macOS
arm64 (Darwin 25.4.0), Python 3.14.6, sobre `37eeaa4`: `python3 refuto.py selftest` →
**1463/1463**, `OK (skipped=12, expected failures=4)`, 842,7 s, código de salida 0.
`check_stdlib_only`, `check_schemas`, `check_wiring`, `check_citas` (65 citas) y
`check_mediciones` (8 mediciones) en verde. Las omitidas son 12 y no las 19 que citan los
mensajes de `3c788a2` y `37eeaa4`: la diferencia son las 7 del diferencial de la regla de validez
de `CERTIFICATE-SPEC §11`, que se declaran `NOT_RUN` cuando `HICON_BIN` no apunta al verificador
Rust. Es una diferencia de entorno, no de árbol; las **pasadas** coinciden.

---

## 0.8.0 — *sin publicar* · codex como runtime de primera clase, y dos huecos que aprobaban en silencio

Medido el **2026-10-30** contra **Codex CLI 0.166.0**, cableándolo a un espacio gobernado. El
guardián lo dejaba pasar en los dos sitios que más importan.

**`apply_patch` escribía en rutas protegidas.** La herramienta de escritura de Codex no es
`Write`: es `apply_patch`, y su carga **no** trae `file_path` ni `content` — trae el sobre del
parche dentro de `tool_input.command`. El guardián no la declaraba escritura, no le extraía ruta,
y el derivador de efectos no entiende el sobre. Extremo a extremo: **un fichero se creó en una
ruta protegida, y después se borró por la misma vía**. Es el modo de fallo que la docstring de
`normalize` ya nombraba: «el día que uno renombre un campo, el guardián deja de gobernar en
silencio y aprobando».

Se añade el dialecto `codex` —medido **isomorfo** al de Claude Code: mismas claves, mismo
anidamiento, misma respuesta `hookSpecificOutput`—, se declara `apply_patch` como escritura, se
leen los destinos del sobre (`Add`, `Update`, `Delete` y **`Move to`**, porque mover algo a una
ruta protegida es escribir en ella) y se evalúan **todos**: basta que uno esté protegido para no
aprobar. Mirar sólo el primero dejaba pasar un parche cuyo SEGUNDO fichero fuera protegido.

**`ask` fallaba ABIERTO.** Misma orden, mismo gancho, las tres decisiones:

| el guardián dice | Codex reporta | efecto real |
|---|---|---|
| `allow` | Failed | ejecuta (acierta por accidente) |
| `ask` | Failed | **EJECUTA** |
| `deny` | Blocked | bloquea |

Codex sólo honra `deny`. `ask` significa «lo decide una persona», y no lo decidía nadie:
verificado con `aws sts get-caller-identity`, el guardián dijo `ask` y la orden se ejecutó.
Afectaba a las **8 clases** que la política reserva a una persona —`git push`, `kubectl apply`,
`terraform apply`, `npm publish`, `aws`, `docker push`, `gh pr`, `glab mr`— y a toda escritura
cuya ruta no se pudo examinar. Mientras Codex no implemente una tercera respuesta, la única
traducción honesta de `ask` a su dialecto es `deny`, **diciéndolo en el motivo**: la persona
sigue decidiendo, pero ejecutando ella la orden. En Claude Code `ask` se queda como estaba,
porque sí lo honra.

**El marcador heredado duplicaba el contexto.** `INICIO` se compara literal. Al renombrar el
producto de `harness` a `refuto`, el bloque viejo dejó de reconocerse: en vez de REEMPLAZARSE
quedó **huérfano**, con el nuevo escrito debajo. Medido en un espacio real: **22 956 B**
duplicados en `AGENTS.md` y `GEMINI.md` que además **contradecían** al bloque vigente, y que un
agente lee de arriba abajo y se cree. `CLAUDE.md` se salvó por usar importación `@` — es decir,
el defecto sólo golpeaba a los agentes que nadie estaba usando. A/B con las mismas 5 preguntas:
**1/5 correctas antes, 5/5 después** de retirarlo. `BLOQUE` reconoce ahora ambos nombres, para
que el próximo renombrado no duplique.

**`codex` como destino de contexto, y conducible.** `TARGETS` no lo incluía: leía `AGENTS.md` por
coincidencia de nombre con opencode, y refrescárselo exigía pasar `--agent opencode`, que es
pedirle al operador que sepa un detalle de implementación para que su agente no lea datos viejos.
Y `chat` no lo admitía en `--agent`.

**`codex mcp-server` fue retirado.** Documentado en `learn.chatgpt.com/docs/mcp-server.md`: «The
`codex mcp-server` command and the standalone `codex-mcp-server` binary have been removed.» Hoy
`codex` lo trata como PROMPT y abre la TUI, así que no responde a `initialize` y el probe
informaba `STARTABLE` por un defecto propio, no de Codex. Se usa `app-server`, que sí responde.

**Vigilante: `NOT_RUN` en este repositorio.** Banco de **20 casos** fuera del árbol, con
regresiones de Claude Code y controles negativos —un parche que bloquease todo también habría
dado verde sin ellos—: **antes 4 PASS · 16 FALLA; después 20 PASS · 0 FALLA**, 2026-10-30.
`grep -rIn "apply_patch" tests/` no devuelve nada (2026-10-30): ni `_rutas_apply_patch`, ni la
evaluación de los destinos extra, ni la traducción `ask` → `deny` tienen hoy una prueba que caiga
si se retiran. Portarlo al árbol queda abierto.

---

## 0.7.4 — *sin publicar* · las palabras comunes de gobierno protegían el código del producto

`policies/**` se acotó el 2026-10-03 por protegerse con `**/`. Las otras seis palabras
—`evidence`, `evidencia`, `inputs`, `insumos`, `gates`, `verification`, `verificacion`— se
quedaron, y son **la misma clase de error**: una palabra común del idioma del dominio usada como
si fuera un nombre reservado.

**Medido sobre el diario del guardián** en un espacio multi-repo real, no sobre un censo de
directorios: de **4 denegaciones por `**/evidence/**`, 3 eran código fuente del producto y 1
gobierno** — ~75 % de error, la misma proporción que ya midió `policies/**`. Un módulo del
producto cuyo dominio ES la evidencia quedaba entero fuera del alcance del agente, incluidos los
ficheros existentes. Y el espacio **no podía repararlo**: retirar el patrón es inexpresable
(`ACUMULA` une), y la excepción es `REDUCE` y levanta `HerenciaIrresoluble`.

El cambio tiene dos mitades, porque anclar a secas habría abierto el gobierno anidado del modelo
SDD:

| lo que se protege | dónde vive ahora | alcance |
|---|---|---|
| palabra **suelta** (`evidence`, `gates`…) | `authority_paths` | la raíz de cada espacio gobernado |
| **forma** de ruta (`sdd/espacios/*/evidencia/**`) | `protected_paths` con `**/` | a cualquier profundidad; cuatro segmentos no colisionan con código |

Medido en el espacio real: **39 directorios** con uno de los 7 nombres, **17 pasan de `deny` a
`allow`** — 4 código fuente (el defecto) y 13 gobierno, que su dueño devuelve con
`authority_paths`, que es `ACUMULA`. Es el error **reparable**; el de antes no lo era. Las siete
retiradas quedan en `RETIRADAS_DE_NORMA` para que `refuto upgrade` nombre el residuo de los
espacios ya instalados.

**Vigilante:** `tests/adversarial/test_nombres_comunes_anclados.py` (**9 pruebas**, A..F) con
control negativo: abrir las palabras comunes **no** abre lo que el arnés reserva. El caso anclado
se prueba con árbol en disco (`TestB`).

**Las 9 pruebas que fijaban la norma anterior a mano.** El cambio las dejó en rojo. Ninguna se
debilita: cada una afirmaba una LISTA de ayer donde lo que quería afirmar era una PROPIEDAD, y la
propiedad se deriva. `test_policy.py` (4) — el motivo pasa de `**/evidencia/**` a `evidencia/**`,
la protección de la RAÍZ es la misma y cambia el patrón que la nombra; los dos casos de palabra
común salen de `test_protege_A_CUALQUIER_PROFUNDIDAD` y entran **afirmados, no escondidos**, en
`test_la_palabra_comun_en_un_hijo_NO_GOBERNADO_no_se_protege`. `test_autoridad_por_raiz.py` (1) —
`TestJ` comparaba contra una lista escrita a mano; ahora es `set(DEFAULT_AUTHORITY) |
{"solo-esto/**"}`, que prueba la **unión** de `ACUMULA` y no el contenido de la tabla.
`test_propagacion_de_norma.py` (4) — el constructor de la sonda asumía `**/<un-segmento>/**` y
fallaba **por sí mismo** con `**/sdd/espacios/*/evidencia/**`; un patrón de directorio se sondea
con un FICHERO dentro.

**Y 7 pruebas más, todas por el mismo instrumento equivocado.** `is_protected()` sólo consulta
`protected_paths`, y desde este cambio las palabras comunes viven en `authority_paths`:
preguntaban por media mitad del vocabulario y recibían `''`, mientras el efectivo seguía
denegando. Se pregunta por las dos. (`test_efectos_cruzados` 3 · `test_violaciones_refinamiento`
1 · `test_gates` 2 · `test_attacks` 1.) La sonda de profundidad de `test_gates` usaba
`repo-hijo/gates/…`, que ya no es gobierno; pasa a `repo-hijo/.harness/policy.json`, nombre que
el arnés **reserva** y cuyo vocabulario no cambió. Afirmar lo otro sería volver a pedir la regla
que dejaba inescribible el código del producto.

**Un rechazo de `engine publish` que no nombraba su causa**, y que es por qué lo anterior costó
dos ciclos de ~14 minutos. `_selftest` resumía la suite con `salida[-1]`, y la última línea de
ESTA suite no es el veredicto: las pruebas de conformidad imprimen su tabla y la última que corre
(`T21`) deja escrito `DECISION: DENY (Desvío y fuga neutralizados)`, que es el resultado
**esperado** de un ataque simulado. Observado dos veces sobre dos commits distintos: la
publicación decía «la copia no se prueba a sí misma: DENY (Desvío y fuga neutralizados)» —una
frase que no nombra ninguna prueba roja y que señalaba al guardián, que no tenía nada que ver—
cuando la causa real eran pruebas en rojo. Ahora devuelve el veredicto de `unittest` y las
primeras cabeceras `FAIL:`/`ERROR:`, que dicen QUÉ cayó.

**Y el resto del trabajo de 0.7.3, que se había quedado a medio confirmar.** El commit que ancló
las palabras comunes arrastró `core/policy.py` de una sesión anterior y dejó fuera a sus
compañeros, produciendo un commit **incoherente**: `core/policy.py` nuevo junto a `core/wire.py`,
`core/guard.py` y `bin/refuto` viejos. Medido: la suite daba verde sobre el ÁRBOL y
`engine publish` daba `FAILED` (failures=2) sobre la copia del commit. **Una medición sobre el
árbol no dice nada del commit mientras los dos no coincidan, y es el commit lo que se publica.**
Lo confirmado ahí: `bin/refuto` resuelve la cadena de enlaces de `$0` —la instalación
recomendada deja `~/.local/bin/refuto` apuntando al repositorio, y `dirname` no resuelve enlaces,
así que `refuto` desde el `PATH` salía 2 con «no encuentro refuto.py» mientras la ruta real
funcionaba—; el diario emite `run_id`, sin el cual no se puede agrupar lo que hizo **una** sesión
ni casar sus decisiones con su `session/open` y su `session/close` (medido: las 37 136 decisiones
de un diario real no llevaban ninguna); y `wire_claude_repos` excluye el área del propio arnés
del plan, porque `.harness/` está en `protected_paths` y el plan se proponía a sí mismo una
escritura que la política del mismo espacio rechaza (1 destino de 111).

Suite: **1463/1463** (`python3 refuto.py selftest`), frente a 1453/1453. Reparto: unit 611 ·
contract 79 · selftest 97 · adversarial 676. 2026-10-05, macOS arm64 (Darwin 25.4.0), Python
3.14.6.

---

## 0.7.3 — *sin publicar* · `--dry-run` escribía, y el informe callaba lo que escribía

Encontrado el **2026-10-04** por sorpresa, no por una prueba: intentando una SIMULACIÓN de
`refuto policy wire` sobre dos espacios instalados y comprobando después que su lanzador había
cambiado de puntero.

**El defecto.** `launcher.install` se llamaba antes de cualquier comprobación de `dry_run`, en los
tres `wire_*`. Así que `policy wire --dry-run` escribía
`.harness/bin/{guard,guard.cmd,installed.json}` —reapuntando el guardián de un espacio a otro
motor— y la salida sólo hablaba de `.claude/settings.local.json`.

Una simulación que escribe es peor que no tener simulación: es el único modo en que alguien
prueba un cambio en producción creyendo que no lo está aplicando.

**El segundo defecto, que es el contrario y se descubrió al arreglar el primero.** Dos `return`
tempranos —la rama `already` y la rama de seco— devolvían una lista NUEVA y descartaban la que ya
traía la acción del lanzador. Medido cableando ocho espacios instalados: siete salieron
«already .claude/settings.local.json» y en los siete el lanzador SÍ se reapuntó, con
`installed.json` cambiando de motor en la misma llamada. El efecto ocurría y el informe lo
callaba. Una lista que omite un fichero se lee como una lista completa — el mismo razonamiento
por el que la enumeración de rutas protegidas del informe de sesión dejó de recortarse.

**Y de paso, idempotencia real.** `_lanzador_al_dia` compara el PUNTERO al motor —en el guion y en
el metadato— en vez de reinstalar siempre. No se compara byte a byte a propósito:
`installed.json` lleva `installed_at`, así que una comparación exacta nunca coincidiría y el
lanzador se reescribiría en cada llamada, subiendo su `mtime` sin que nada hubiera cambiado.
Segunda ejecución seguida: `already` y `mtime` sin tocar.

**Vigilante:** `tests/adversarial/test_seco_no_escribe.py` (9 pruebas). Hace una **huella sha256
del árbol** antes y después y la compara, en vez de afirmar sobre la lista devuelta: la lista ya
era correcta cuando el defecto existía —decía «simulación» mientras el disco cambiaba—, así que
afirmar sobre ella es afirmar sobre lo que el código dice que hizo. Cubre las dos mitades: que el
seco no escriba y que el seco **declare**, incluida la rama `already`, que es donde se escapó.

Seis pruebas de `test_wire`, `test_launcher` y `test_session` afirmaban sobre la lista por
POSICIÓN (`["already"]`). Ahora afirman por RUTA: la posición era lo que las hacía frágiles, y lo
que permitía que el informe creciera sin que nadie lo notara.

**Y un tercer defecto, del propio control que lo paró.** El `pre-push` quedó en rojo por
`check_wiring`: recorre el ÁRBOL DE TRABAJO con `rglob("*.py")`, así que veía un guion de
remediación bajo `artifacts/harness/` —ignorado por git, nunca publicado, para que lo ejecute una
persona— y lo declaraba «nadie lo importa». El control tenía razón en su regla y se equivocaba de
SUJETO: un fichero que git ignora no forma parte del grafo de módulos. Ahora los excluye, con
`git ls-files --others --ignored`, y no debilita nada: en CI el árbol es un `checkout` limpio, el
conjunto excluido es vacío y el control mide lo mismo que medía. Vigilado por
`tests/unit/test_check_wiring_alcance.py`, que fija las dos mitades — lo ignorado se excluye, lo
NO ignorado sigue delatándose — porque sin la segunda la exclusión sería una puerta trasera.

Suite: **1453/1453** (`python3 refuto.py selftest`), frente a 1439/1439.

---

## 0.7.2 — *sin publicar* · el gobierno se protege por autoridad, no por nombre de directorio

Medido el **2026-10-03** en macOS 25.4 / Python 3.14.6, sobre **11 espacios gobernados** y
**40.327 ficheros reales**. ADR-0021.

**El defecto que obliga a un mecanismo nuevo y no sólo a corregir datos.** `protected_paths`
tiene un solo vocabulario —un glob sobre la ruta relativa al espacio— y por ahí se forzaban dos
semánticas distintas: «este artefacto esté donde esté» (`.harness/`, nombres reservados) y «el
artefacto de gobierno de un espacio, en SU raíz» (`policies/`, palabra común que el producto
también usa). Con un solo vocabulario había que elegir entre dos errores, y los dos se midieron:

```
**/policies/**   61 directorios `policies/` clasificables en un espacio real: 46 de código y
                 15 de gobierno. ~75 % de error, e irretirable desde el espacio.
policies/**      sólo la raíz: el documento de norma de cada repositorio hijo, reescribible.
```

**`authority_paths`.** Campo nuevo cuyos patrones se comparan contra la ruta relativa a cada
**raíz de autoridad** que contenga al objetivo —un directorio con `.harness/`, y la raíz del
espacio siempre—. De fábrica, `("policies/**",)`:

```
policies/reglas.rego                      deny   raíz del espacio: es gobierno
repo-hijo/policies/base.json              deny   raíz de autoridad «repo-hijo»
ai/…/src/kernel/mk/policies/x.rs          allow  ninguna raíz lo ancla: es código
domain/governance/policies/x.yaml         allow  ídem
```

Sobre los 40.327 ficheros: **cero** denegados por una regla `policies`. Se evalúa en TODAS las
raíces que contienen al objetivo y no en la más cercana, para que plantar un `.harness/` más
profundo no pueda desproteger nada: la evasión pasa de improbable a **inexpresable**. Monotonía
`ACUMULA`, así que un cliente declara su gobierno (`gobierno/**`) y sus proyectos no lo retiran.
El informe de turno cero lo declara **aparte** de `protected_paths` y diciendo contra qué se
compara: listarlos juntos haría que el agente se autocensurara sobre su propio código.

**Seguridad · A05 fallaba abierto con el almacén de confianza ausente.** Encontrado al ejercer el
ciclo de cambio protegido como vía legítima de administración, que es lo que hay que hacer antes
de declarar algo bloqueado. `core/change.py::apply` decía `if trusted:`, así que un almacén
ausente o vacío saltaba A05 entero. Medido de punta a punta por el protocolo:

```
propone  «agente»             ->  propuesta creada
autoriza «revisor-humano»     ->  token EMITIDO (identidad inventada, par de claves propio)
aplica   gates/g_colado.py    ->  *** APLICADO ***
```

Lo mismo con `verification/**` y `evidence/**`: un agente escribiendo **su propio juez y su
propia evidencia** con sólo inventarse un segundo nombre. A02 verificaba la firma y por eso no se
notaba —verifica contra la clave pública que el token TRAE—, y sólo `.harness/policy.json` se
salvaba, por A03. Un almacén vacío es un ámbito vacío, y aquí un ámbito vacío no aprueba. Las 15
pruebas de `TestChangeGovernanceA01A15` escribían el almacén en `setUp`: cubrían A05 en el caso
«hay almacén» y ninguno del caso «no hay», que es el estado de los 11 espacios medidos.

**Riesgo residual declarado, no cerrado.** Quien pueda escribir
`.harness/trusted_authorizers.json` puede autoinscribirse. Es la misma frontera de confianza que
la política, y no se puede estrechar desde dentro del espacio.

**Hallazgo con cifra que NO se cambia aquí.** `policies/` no era especial: `insumos` (112
ficheros reales denegados), `verificacion` (146), `evidencia` (80), `evidence` (75) siguen
globeadas con `**/` y una parte es código del producto —un componente Angular llamado `insumos/`
no es el directorio de insumos de un espacio gobernado—. El mecanismo para arreglarlo ya existe y
sería un cambio de datos, pero aquí equivocarse de menos desprotege la EVIDENCIA, y eso exige que
el dueño de cada espacio clasifique. Queda medido, no tocado.

Suite: **1439/1439** (`python3 refuto.py selftest`, 529 s), frente a 1407/1407 antes del cambio.
`scripts/preflight.py`: **15 controles PASS**.

---

## 0.7.1 — *sin publicar* · la norma protegía un árbol entero para cubrir un fichero, y dejaba escribible el gancho que vigila

Medido el **2026-10-03** en macOS 25.4 (Python 3.14.6), con el guardián real y la política de
fábrica. Dos defectos opuestos en la misma lista escrita a mano, `core/policy.py::DEFAULT_PROTECTED`.

**Sobre-bloqueo irreparable.** `**/policies/**` existía para cubrir `policies/base.json`, la
capa 1 de la cadena de herencia, y cubría cualquier directorio llamado `policies/` a cualquier
profundidad — el código del producto incluido:

```
Write  security/policies/acceso.rego      →  deny  («**/policies/**»)
Write  apps/web/policies/rate-limit.ts    →  deny  («**/policies/**»)
```

Y **el espacio no podía retirarlo**: `protected_paths` es `ACUMULA`, así que redeclarar la lista
sin el patrón deja el efectivo igual (la unión), y la excepción que lo compensaría va en
`writable_paths`, que es `REDUCE`, así que declararla levanta `HerenciaIrresoluble` y el guardián
**deniega todo**. Las dos direcciones del error no cuestan lo mismo: lo que falta lo añade el
dueño del espacio con una línea; lo que sobra no lo puede quitar nadie desde ahí. Acotado a
`policies/base.json`, derivado de `RUTA_BASE` para no escribir el nombre dos veces.

**Infra-bloqueo: 3 de 7 artefactos del guardián eran reescribibles.** La lista enumeraba a mano
`.claude`, `.agents`, `.kiro`, `.codex`, y los runtimes soportados son más. Derivando los
artefactos de `compile_policy` de cada adaptador y pasándolos por `decide_write`:

```
.gemini/hooks/harness-guard.json   allow   ← el fichero que INSTALA el guardián
.aidlc/verification-bridge.json    allow   ← qué puertas exige cada etapa
opencode.harness.json              allow   ← la política compilada de opencode
```

Añadidos `**/.gemini/**`, `**/.aidlc/**` y `**/opencode.harness.json`. El primero cubre además
`.gemini/policies/harness.json`, que hasta hoy sólo estaba protegido **por accidente** —coincidía
con `policies/**`—: acotar el patrón sin esto habría convertido una protección incidental en un
agujero, y nada lo habría dicho.

**El vigilante, que es la mitad que impide que vuelva.** `tests/selftest/test_artefactos_del_guardian.py`
deriva la tabla de los adaptadores en vez de repetirla: un adaptador que escriba donde no se
protege deja la suite en rojo. Falsado reponiendo la lista anterior en el fuente de una copia del
árbol → **12 fallos**. Repetir la lista a mano es exactamente cómo divergió.

**Lo que esto NO arregla, y hay que decirlo.** Una protección retirada del motor **no se va de un
espacio ya instalado**, por el mismo mecanismo que hace que una nueva llegue sola: el fichero del
espacio sigue declarando el patrón viejo y `ACUMULA` lo mantiene vivo. Medido sobre **11 espacios
instalados**: nueve declaran `policies/**` anclado a la raíz —así que el bloqueo en profundidad
desaparece solo y queda el de la raíz— y uno lo declara como `**/policies/**` en el documento del
**padre**, de modo que conserva el bloqueo entero. `refuto upgrade` lo mide y lo nombra como
residuo (`_residuo_de_norma`, clave `policy_residue` del sobre), con el fichero que lo declara y
por su propia palabra —«⚑ sobra», no «✗ falta»: las dos listas se arreglan al revés—. Retirarlo es
acto de persona: `.harness/policy.json` está protegido, y una herramienta que se reescribiera
sola el fichero que la gobierna no estaría gobernada por él.

La primera versión de ese control miraba sólo el `.harness/policy.json` del espacio y daba «sin
residuo» al único espacio con herencia real de tres capas, que lo tenía completo. Se corrigió
recorriendo la cadena `extends`; la prueba que lo fija está en
`tests/selftest/test_propagacion_de_norma.py::test_lo_encuentra_tambien_cuando_lo_declara_el_PADRE`.

Suite: **1407/1407** (`python3 refuto.py selftest`, 579 s, 2026-10-03, macOS arm64, Python
3.14.6), frente a 1390/1390 antes del cambio.

---

## 0.7.0 — *sin publicar* · pedir privilegio se rechaza por lo que la orden hace, no por el nombre del binario

Medido el **2026-09-29** con el guardián real y la política de fábrica: de **23** formas de
invocar privilegio, **12 pasaban sin freno**. Ocho eran el mismo programa escrito de otra manera
—`/usr/bin/sudo`, `../../usr/bin/sudo`, `/usr/bin/env sudo`, `'sudo'`, `"sudo"`, `su'do'`,
`\sudo`, `$(which sudo)`— y cuatro eran programas que la lista no nombraba: `doas`, `su root`,
`sudoedit` y `osascript … with administrator privileges`, que eleva sin escribir «sudo» en
ninguna parte. ADR-0020.

Y un quinto canal, que encontró una prueba de este mismo trabajo: **el cuerpo de `-c`**. Pasaban
enteros `su <u> -c '…'`, `sudo -u <u> -c '…'`, `doas -u <u> -c '…'` y `xargs -I{} sh -c '…'` —
un canal por el que pasaba **cualquier** orden sin examinar.

**El dato que impedía el arreglo obvio.** De **3.624** invocaciones reales en 13 espacios,
**3.405 son `su <usuario> -c …`**: una sesión con privilegios ejecutando el trabajo como la
persona para no dejar ficheros de root detrás — lo que el aviso de `SessionStart` pide hacer.
Añadir `su:*` a secas habría puesto en rojo el camino correcto, que es el modo de muerte que
este repositorio ya midió dos veces (`_partir` con `grep -rn "rm -rf"`, `dd:*` con `ddev up`).

**Corregido**

- **`core/privilegio.py`**: clasifica cada segmento en `ELEVA` · `BAJA` · `NINGUNO` ·
  `INDETERMINADO`, y normaliza el programa quitando ruta, comillas, escapes y envoltorios con
  sus opciones. Una regla de elevación **no se aplica a una cesión**.
- **`INDETERMINADO` no es `NINGUNO`.** `$(which sudo) id` salía `allow` — una certeza falsa
  sobre un programa que nadie conocía. Ahora `ask`.
- **La regla se lee por lo que dice**: si la política rechaza pedir privilegio y la orden pide
  privilegio, se rechaza aunque ningún patrón nombre ese binario. Es lo que cierra `osascript`
  sin enumerar cada programa de cada sistema.
- **Lo que un elevador o un intérprete va a ejecutar se examina**, por los dos canales —el cuerpo
  de `-c` y la orden **posicional**— y **recursivamente**: la expansión es una cola, no una pasada.
- **`su`, `doas`, `sudoedit` y `pkexec` entran en la lista base.** Nombrar sólo al más común
  dejaba el control en función de qué binario tuviera instalado la máquina.
- **El camino legítimo llega también a los elevadores no nombrados.** `privilege_grants` ya
  existía (ADR-0016); sin esto, la misma orden sería autorizable o no según qué binario usara.

**Lo que no se rompe, y tiene su prueba:** las 3.405 cesiones, `ls`, `git status`, `ddev up`,
`ddgr`, `grep -rn 'sudo' .`, `echo "no uses sudo nunca"`, `sudoku`, `subl`, `grep -c`,
`xargs -n1`, `docker run -c 512`.

### Y cuatro rodeos que el primer arreglo dejó abiertos

Se midieron atacando la versión **ya corregida**. Ninguno lo habría encontrado una prueba escrita
desde el diseño: los cuatro salen de preguntarle al código «¿y si lo escribo de otra manera?».

- **La orden posicional de un elevador.** `sudo -u <u> rm -rf /` → `allow`, con `rm -rf /` desnudo
  en `deny`. Se cerró el canal `-c` y no el posicional, que **no necesita `-c` ni comillas**.
  `clasificar` ya calculaba esa orden en `resto` y nadie la miraba. Seis órdenes destructivas.
- **Un nivel más de anidamiento.** `sh -c 'sh -c "rm -rf /"'` → `allow`, con un solo nivel en
  `deny`. La expansión era de una pasada: el cuerpo se extraía y no se volvía a expandir. «Cuántas
  capas escribió quien lo lanzó» decidía si la orden se examinaba.
- **La caja del nombre.** `SUDO id` → `allow`, y `/usr/bin/SUDO` **existe y es ejecutable** en un
  sistema de ficheros sin distinción de caja: no era un caso teórico.
- **Una regla que se ignoraba en silencio.** Con `sudo -u nadie:*` en `command_deny`, la orden
  `sudo -u nadie id` salía `allow`: `_patron_de_elevacion` clasificaba sólo el **primer token**
  del patrón, así que leía como «regla de elevación» a una que nombra un usuario concreto — y
  ésas se saltan para las cesiones. La regla estaba en la política, se compilaba al dialecto del
  agente, se leía en el informe de sesión… **y no hacía nada.** Peor que no tenerla: quien la
  escribió creía estar protegido.

Los cuatro tienen el mismo defecto de método detrás: **se arregló el caso medido en vez de la
propiedad.** «El cuerpo de `-c` se examina» es un caso; «lo que un elevador va a ejecutar se
examina» es la propiedad, y sólo la segunda cierra el posicional.

**Coste**, porque el guardián corre en el camino crítico de cada orden: **≤1,5 ms** por decisión
en las formas de uso reales, **57 ms** en una cebolla adversarial de 40 capas, con
`_TOPE_EXPANSION = 400` — dos órdenes de magnitud por encima del máximo del corpus (4 segmentos).

### RETRACTACIÓN · R-04 se midió en APFS y se afirmó para todas las plataformas

Lo encontró **CI, no una prueba local**, y por eso importa: en `ubuntu-latest` (Python 3.10 **y**
3.13) cuatro pruebas de identidad de objeto salieron en rojo con el **mismo `ino`** —`9180471`—
antes y después de sustituir el fichero. **En ext4 el inodo liberado se reutiliza de inmediato**;
en APFS no. `(dev, ino, tipo, nlink)` es por tanto idéntico a los dos lados de la sustitución, y
la propiedad que R-04 declaraba cerrada **no se cumple en Linux**.

No se vio antes porque estas pruebas **nacieron después de la última corrida verde en Linux**: la
CI verde de PR #6 es anterior a ellas. Es el fallo que este repositorio advierte de sí mismo,
cometido aquí: una propiedad medida en una plataforma y afirmada para todas.

- La identidad añade **`nacimiento_us`** (`st_birthtime`) donde el sistema la expone.
  `ctime_ns` está descartado: cambia también al reescribir, y la identidad responde «¿es este
  fichero?», no «¿tiene el mismo contenido?».
- **`IDENTIDAD_DISTINGUE_REUSO_DE_INODO`** declara si la plataforma permite distinguirlo. Donde
  no, las pruebas de sustitución dan **`NOT_APPLICABLE` con su motivo** — no fallan, y sobre todo
  **no aprueban en falso**.
- Dos **controles negativos** exigen que el predicado y los campos de la identidad digan lo
  mismo: el día que Linux exponga la hora de creación, uno de los dos pone la corrida en rojo.
- Falsado simulando ext4 (`lstat` sin `st_birthtime`): los 4 fallos pasan a omisiones declaradas,
  **0 fallos y 0 errores**.

**No se cierra, y se dice por qué:** Linux no expone la hora de creación por `os.stat` —está en
`statx`, que CPython no enlaza—, así que con `lstat` no hay campo que consultar. Cerrarlo pide
otro instrumento: `statx`, o retener un descriptor entre decisión y ejecución, que un gancho
`PreToolUse` no tiene. Ver `docs/assurance/REMEDIATION-LOG.md` §R-04 · RETRACTACIÓN.

### `datos-personales` emitía un `PASS` falso

El control dio **`PASS`** con «0 fichero(s) con coincidencia» mientras dos ficheros camino de este
mismo commit llevaban **19 veces** el nombre de la cuenta del sistema de quien los escribió, en un
repositorio **público**. Dos huecos independientes, y hacían falta los dos arreglos:

- **el alcance era `git ls-files` a secas**, que no ve lo no rastreado. Avisar sólo de lo ya
  versionado es avisar cuando el dato está en el historial, que es cuando ya no sirve: un dato
  personal publicado no se retira con un commit. Ahora mira `--cached --others --exclude-standard`,
  que es la definición de «lo que saldría en el próximo `git add -A`» — **296** ficheros.
- **un nombre de cuenta no tiene forma**, así que ninguna expresión regular puede describirlo.
  Sólo se puede comparar contra la de esta máquina, **leída del entorno en cada corrida y nunca
  escrita en el repositorio** — la lección de `_MARCAS_DE_CREDENCIAL` vale igual aquí: escribir el
  nombre en el control para poder detectarlo sería filtrarlo. El **nombre** de la persona queda
  fuera a propósito: `NOTICE` y `pyproject.toml` son donde la autoría debe estar.

La puerta **declara ahora qué mitad pudo comprobar**: en una máquina sin cuenta personal en el
entorno, «patrón + cuenta» y «patrón SOLO» no son el mismo `PASS`. Y `runner`, `root`, `ubuntu` y
seis más se exceptúan por VALOR, porque en CI `$USER` es `runner` y la palabra sale en **29**
ficheros por motivos legítimos: un detector que marca lo normal enseña a ignorarlo.

---

## 0.6.2 — *sin publicar* · el diario dice qué claves trajo la respuesta, no qué valores

Medido el **2026-09-29** sobre **86** `tool/result` reales de tres espacios: **82** quedaron en
`ok=None`, y los cuatro determinados eran los fabricados a mano en las pruebas. Es decir: con el
runtime real, `ok` no aportaba nada — ninguna de las claves que se buscan (`exit_code`,
`is_error`, `interrupted`…) venía en la respuesta. Y el evento **no guardaba con qué averiguar
cuáles sí venían**, así que la telemetría describía su propio hueco sin dar forma de cerrarlo.

Ahora cada `tool/result` registra los **nombres** de las claves que trajo la respuesta. Los
nombres bastan para arreglar la extracción en la siguiente tanda; los valores no pueden ir —un
`stdout` en el diario sería filtrar el trabajo entero a un fichero que se lee dentro de un año—.
Acotado a 16 claves de 40 caracteres, con prueba de que el contenido no se cuela.

---

## 0.6.1 — *sin publicar* · una rotura reconocida se declara; no se borra ni se ignora

Medido el **2026-09-28** en un espacio real de 13.063 eventos: **dos** roturas de la cadena, las
dos del **2026-09-24**, y las dos con la misma firma — dos eventos con el mismo `prev` y
milisegundos de diferencia. Es la carrera de concurrencia del guardián, cerrada el **2026-09-25**
(`7eb0945`). Ninguna huella alterada: los cuatro eventos implicados reproducen su propio digest.

El diario decía «manipulación» de algo que fue concurrencia, por un defecto que ya no existe — y
lo decía **para siempre**: `status` daba `NO INTEGRABLE` en cada corrida y el espacio no podía
volver a operar. Eso deja dos salidas malas: convivir con una alarma permanente hasta aprender a
ignorarla, o **borrar el diario**, que es la manipulación más simple que existe. El sistema
empujaba a la peor. ADR-0019.

**Añadido**

- **`CICATRIZADA`**, un estado propio del diario: ni `INTEGRA` —el tramo anterior a una cicatriz
  no está atado al posterior— ni `ROTA` —las discontinuidades son exactamente las declaradas—.
- **`.harness/evidence/discontinuities/declared.json`**, con `line`, `found_prev`,
  `expected_head`, `cause`, `declared_by` y `declared_at`. Los seis, sin valores por omisión. El
  fichero vive bajo `evidence/`, que la política protege: lo escribe **una persona**.
- **La huella se sigue exigiendo**, y con el `prev` que el evento declara. Lo que la cicatriz
  autoriza es el **salto**, nunca un contenido incoherente. Sin esa precisión la primera
  implementación acusaba de «editado después» a un evento auténtico — lo cazó el diario real.
- **`anclar` devuelve `BLOCKED` sobre una cadena cicatrizada**, antes de abrir ninguna conexión:
  un ancla afirma «el diario medía n y su cabeza era h», y con un salto en medio eso es más de lo
  que la cadena sostiene.
- **`status` no la llama fallo.** Un texto que diga «no se sostiene» de algo que una persona ya
  reconoció empuja a buscar la forma de que desaparezca, que es de donde veníamos.

- **`scripts/declarar_discontinuidades.py`**, que construye la declaración leyendo el diario en
  vez de a mano. Se niega a escribir si alguna huella no reproduce su contenido (eso es una
  edición, no una carrera), si algún `prev` no existe en el diario (el evento se ancló a algo
  que nunca hubo), si alguna línea no es JSON, o si falta `--firma` — una discontinuidad
  reconocida por nadie es casi lo mismo que borrarla. CI lo ejecuta **en seco** sobre este
  repositorio y exige que diga «nada que declarar»: una herramienta que escribe en una ruta
  protegida tiene que fallar en voz alta si empieza a proponer cicatrices sobre una cadena sana.
- **La firma de la carrera no es la intuitiva.** «El evento anterior encadena al mismo `prev`»
  sólo caza dos escritores; con tres, el tercero se ancla a la cabeza que dejó el **primero**.
  Medido: con la definición estrecha, un espacio de 30.459 eventos daba un falso «revisar a
  mano». Lo que define la carrera es que el `prev` sea **una huella real y reciente del propio
  diario**: el evento se ancló a un estado que existió, sólo que no al último.

**Lo que se midió es que NO abre una puerta.** Editar un evento, borrarlo, insertarlo, truncar la
cola, reutilizar una declaración para dos roturas, declarar una que no existe, o aportarla
ilegible, incompleta o con otro esquema: los siete siguen dando `ROTA`/`DESALINEADA`. Son la
mitad de `tests/adversarial/test_discontinuidades.py` — lo que había que demostrar no es que el
mecanismo funcione, sino que no sirve para nada más.

---

## 0.6.0 — *sin publicar* · el motor que juzga deja de ser el árbol que se edita

Medido el **2026-09-28** sobre la instalación real. Dos hechos, no dos ideas. ADR-0018.

**El primero:** `.harness/bin/guard` hace `cd $HARNESS_HOME && exec python3 -m core.guard`, y
`HARNESS_HOME` era **el árbol de trabajo de refuto**. **12 espacios** apuntaban al mismo árbol:
cada decisión del guardián en telhar, rfx o banorte ejecutaba los ficheros que hubiera en ese
directorio en ese instante, sin commit y sin aviso. Editar `core/policy.py` gobernaba doce
espacios en caliente.

**El segundo:** había **52.131 eventos** en 13 espacios y ninguna herramienta que los leyera; y
lo que llevaban no respondía la pregunta que se les hacía. Se sabía qué se decidió y cuándo, no
cuánto costó ni si funcionó.

**Añadido**

- **`refuto engine publish | use | list | show`.** Un motor publicado es una copia de un
  **commit** (`git archive`, no el directorio) en `<raíz>/<commit>`, y `current` dice cuál
  gobierna. Árbol sucio → `FAIL` antes de copiar nada: lo que no está entero en un commit no se
  puede reconstruir para comprobar qué juzgó. La copia **ejecuta su propia suite** antes de
  recibir a nadie; saltárselo se puede y queda `verified: false` en `published.json`.
- **`refuto telemetry [--dias N] [--todos]`.** Lee los diarios y responde dónde se va el día:
  fricción, reglas que más frenan, coste de decidir, cuánto tardan las herramientas y cómo
  acabaron. **Ninguna cifra sin su cobertura**: sobre el diario existente la de latencia es del
  0,2 %, y publicar una mediana sin ese número al lado sería otra cifra distinta de la que
  aparenta.
- **Cada decisión dice lo que costó** (`duration_ms`) **y qué operación es** (`entrada_digest`).
  El reloj empieza dentro del proceso: medido, decidir cuesta **12,2 ms de los 82 ms** de
  extremo a extremo, así que el 85 % es arrancar el intérprete y optimizar la decisión no
  serviría de nada. Esa separación es el dato.
- **Un gancho `PostToolUse` registra el desenlace** (`tool/result`). No decide y no bloquea:
  corre después de que la herramienta actuara, así que bloquear no desharía nada y sí rompería
  la sesión. `ok` tiene **tres** valores y el tercero es el que importa — `PostToolUse` no
  promete un código de salida, y «sin determinar» no es «fue bien». La duración real de una
  herramienta es la distancia entre sus dos eventos, casados por `entrada_digest` y **no** por
  cercanía: con varias en vuelo, la cercanía empareja la de otra.
- **Los lanzadores reenvían sus argumentos**, que es lo que permite que el mismo sirva para
  decidir antes y registrar después sin instalar dos.
- **El lanzador conserva el enlace `current` en vez de resolverlo.** `launcher.install`
  normalizaba con `resolve()`, que **sigue** los enlaces simbólicos: un `HARNESS_HOME` de
  `<raíz>/current` quedaba grabado como `<raíz>/<commit>`, y con eso `engine use` —cuyo trabajo
  es mover todos los espacios a la vez— no movía a ninguno. El docstring afirmaba la propiedad
  y el código no la cumplía; se vio al cablear el primer espacio contra un motor publicado.
  Comprobado después: tocar la copia cambia el comportamiento del espacio cableado a ella, el
  espacio cableado al árbol no se entera, y `engine use` devuelve al motor anterior **sin
  re-cablear nada**.

- **El aviso de sesión ya no se duplica al re-enganchar.** La limpieza buscaba sólo la marca
  `_generado`, y las versiones anteriores escribían el aviso de root sin ella: al volver a
  enganchar no se reconocía y se añadía otro igual. Medido al cablear un espacio real que ya lo
  tenía — dos avisos idénticos donde hay que ver uno, y un control que se imprime dos veces
  enseña a no leerlo. Ahora se reconoce por la marca **o por el comando**, con comparación
  exacta para no llevarse por delante el `SessionStart` de otra persona (las dos mitades, con su
  prueba).

**Y una prueba que se negó a aprobar lo que no podía comprobar**

La primera publicación verificada salió `FAIL`: la copia daba 1103/1104. El motivo no era un
defecto del motor sino `test_el_arbol_rastreado_esta_limpio`, que usa `git ls-files` — y una
copia de `git archive` no lleva `.git` a propósito. La prueba hacía lo correcto («no se pudo
comprobar» no es verde); lo que faltaba era distinguir *no comprobable* de *no aplicable*. Ahora
sin repositorio se salta declarando el motivo, y donde sí lo hay exige lo mismo que antes.

**Sobre añadir una biblioteca de telemetría**

No se añadió, y no por gusto. Medido: LangGraph **no está instalado** en la máquina y no lo usa
ningún agente de este ecosistema — los runtimes que el guardián decide son `claude` (51.387
decisiones), `antigravity` (246) y `kiro` (87). Una dependencia aquí rompe ADR-0002 por su razón
literal: «añade una superficie de suministro al programa cuyo trabajo es vigilar la superficie de
suministro». Un exportador OTLP **por HTTP con `urllib`** da lo mismo sin dependencia y queda
declarado como trabajo siguiente.

---

## 0.5.1 — *sin publicar* · lo que la auditoría del ancla encontró abierto

Medido el **2026-09-28** sobre `0fa7ceb`, árbol limpio, Darwin 25.4.0 arm64, Python 3.14.6, contra
`ai/concordia @ e57bc7a` (4 procesos `hicon node` en loopback, binario construido para la auditoría).
El informe completo, con lo que resistió y lo que no, está en
[`docs/assurance/AUDITORIA-ANCLA-CONCORDIA.md`](docs/assurance/AUDITORIA-ANCLA-CONCORDIA.md).

**Corregido**

- **El `engine_digest` del ancla se vuelve a comprobar.** Se certificaba y nadie lo miraba:
  medido, se ancló con un motor y se releyó el ancla con otro **mutado** → `PASS`, sin una
  palabra. La afirmación de ADR-0017 de que ese campo «ata `I6'` a terceros» sólo valía si un
  tercero lo comparaba a mano. Ahora una discrepancia es `INCONCLUSIVE` —no `FAIL`: el
  certificado sigue siendo válido, lo que no se puede establecer es a quién atribuir el veredicto—
  y se cierra volviendo a anclar. `estado_del_anclaje` toma el motor de `digest_motor()` si no se
  lo dan: omitir el parámetro **no** desactiva el control.
- **`timeout_s` acota de verdad la duración del anclaje.** Declarando 2 s, una réplica que gotea la
  respuesta lo estiraba a **34,4 s**, y cuatro a **104,7 s** (52×): el plazo de `urllib` es por
  operación de socket y se reinicia con cada byte. Ahora hay un presupuesto único para toda la
  operación… y, porque con eso no bastaba —`buscar_entrada` seguía en **226 s** con 1 s de
  presupuesto, por una sola respuesta de 1,1 KB goteada—, el cuerpo se lee a trozos mirando el
  reloj entre uno y otro: **226 s → 1,02 s**. Con `LIMITE_RESPUESTA` de 8 MiB, porque el
  presupuesto acota el tiempo y no la memoria.
- **`policy_digest` dice por qué no hay digest.** Escribía `""` dentro de la carga que firma el
  quórum, y un campo en blanco no dice «no se pudo»: no dice nada. Ahora `sin-politica` (no hay
  fichero) o `irresoluble` (lo hay y no resuelve), que es la distinción que `core/run.py` ya hacía.
- **CI ejecuta `scripts/e2e_ancla_concordia.py`.** `check_wiring` salía con 1 en `0fa7ceb` y con 0
  en `e948152`: la propia integración del ancla introdujo la desconexión. El guion termina
  declarando un estado del vocabulario con su código —`PASS` 0, `FAIL` 1, `NOT_EXECUTABLE` 2 si no
  hay `hicon` o el clúster no levanta— y CI publica el que salga. Sin binario queda
  `NOT_EXECUTABLE`, que **no es un aprobado** y se dice en el propio trabajo. No se sustituyó el
  clúster por un doble: eso eliminaría justo la frontera que el E2E existe para cruzar.

- **El punto base de Ed25519 se comprueba también con `python -O`.** Era un `assert`, y un
  `assert` desaparece con optimizaciones: en el módulo que decide si una firma vale, la única
  comprobación del punto base quedaba sin ejecutar justo en el modo en que nadie la mira. Con él,
  `scripts/preflight.py` llevaba en `FAIL` desde `3dd76e2` (B101). Ahora es un `if` con
  `RuntimeError`, y el preflight vuelve a `PASS` con sus 15 controles.

**Notas de la auditoría que no son cambios**

- El clúster de concordia se degradó solo a los 7,4 min —`InsufficientPeers` en el primario,
  cambio de vista perpetuo— **mientras `/health` seguía en `ok` y `/v1/order` seguía devolviendo
  `accepted: true`**. Ninguna orden se ejecutó y refuto respondió `NOT_EXECUTABLE`: no creerse ni
  el código HTTP ni el `accepted` dejó de ser una precaución de diseño y pasó a ser algo medido.
  No se reprodujo (25/25 anclajes en una segunda ventana de 25 min, 0,26 s cada uno).
- El manifiesto de refuto **sigue sin declarar `anchoring`**: en este repositorio el ancla es
  `NOT_APPLICABLE`. Activarlo es una decisión de persona.

---

## 0.5.0 — *sin publicar* · el ancla del diario existe, y la certifica un quórum

Medido el **2026-09-27** sobre `e948152` + árbol sucio del 25-sep, Python 3.12.12, macOS arm64,
contra `ai/concordia @ 3843613` (4 procesos `hicon node` reales en loopback). ADR-0017.

**Añadido**

- **`refuto evidence --anchor` existe.** Hasta hoy `core/evidence.py` citaba esa bandera y no
  estaba; los seis ataques al diario que sólo se detectan con ancla publicada (C-02) estaban
  cerrados en el motor y abiertos en la práctica. El ancla es un checkpoint
  `{origin, size, root, engine_digest, policy_digest, membership_digest, run_id}` ordenado por
  consenso y **certificado por `≥ q` réplicas** de concordia (`telhar:v1:ordered-evidence-entry`),
  guardado con sus bytes originales en `.harness/evidence/anchors/` y anotado en el diario como
  `evidence/anchor`. `--anchor-check` lo vuelve a verificar OFFLINE.
- **`refuto verify` ancla la cabeza tras cada corrida** si el manifiesto declara `anchoring`; el
  estado del ancla es una segunda dimensión del sobre (`payload.anchor`) y sólo se funde en el estado
  agregado: un ancla que no se sostiene impide el PASS; un ancla válida no rescata una puerta en rojo.
- **`refuto status` relee el ancla sin red** y la contrasta con el pin y con el diario de ahora:
  truncar la cola, sustituir el diario, rollback o vaciarlo dan `FAIL` (medido en CLI real).
- **`core/ed25519.py`**: verificación Ed25519 RFC 8032 con sólo `hashlib` (ADR-0002 intacto). Sin
  firma, sin secretos. Conformidad: RFC §7.1 TEST 1; 21 vectores canónicos de concordia idénticos a
  `hicon verify-entry` en veredicto, firmantes, `q`, `entry_digest` y motivo; 200 mutaciones de un
  bit coincidentes; regeneración byte a byte del vector 01 desde la semilla de `testkit.rs`.
- **`core/concordia.py`**: verificador del certificado escrito desde `CERTIFICATE-SPEC.md` §2–§6
  (no traducido del Rust), cliente `urllib` con plazo declarado, pin de membresía con dos fuentes
  (manifiesto e invocador) que deben coincidir, y verificación offline de anclas guardadas.
- `schemas/manifest.schema.json`: sección `anchoring` (cerrada; exige `provider`, `endpoints`,
  `membership_digest`).
- **Sólo local hasta la publicación** (decisión de la persona, 2026-09-27): `anchoring.endpoints`
  admite únicamente `127.0.0.1`, `localhost` y `[::1]`, en el esquema Y en `core/concordia.py::anclar`
  (`es_local`, antes de abrir ninguna conexión; un endpoint remoto → `BLOCKED` sin evento de red).
  No son locales: `LOCALHOST` en mayúsculas, un dominio pegado detrás de la IP, un usuario delante
  de la IP con otro host detrás, ni `ftp://`. Levantar la
  restricción es un cambio de una línea en cada sitio y una decisión de persona, no un parche.

**Reglas que las pruebas fijan** (`tests/adversarial/test_ancla_{ataques,invariantes,cli}.py`,
`tests/contract/test_concordia_vectores.py`, `tests/unit/test_ed25519.py`: 102 pruebas)

- Clúster caído, plazo vencido, respuesta vacía o basura, orden aceptada y nunca ordenada, `502`,
  certificado incompleto en todas las réplicas → `NOT_EXECUTABLE`. Nunca PASS.
- Firma rota, firmante ajeno, duplicado, membresía ≠ pin, membresía manipulada, carga distinta,
  campo fuera del contrato, replay, ancla reescrita con el mismo nombre, ancla de otro diario,
  diario truncado/reescrito/borrado/vaciado tras el ancla → `FAIL`.
- Sin pin → `BLOCKED`; `--offline` con anclaje declarado → `BLOCKED`; ancla ausente o ilegible →
  `INCONCLUSIVE`. Un espacio sin `anchoring` no cambia en nada.
- Añadir atestaciones basura a un certificado válido no lo invalida ni cambia sus firmantes, y la
  basura queda listada (SPEC §5); quitar una necesaria lo invalida.

**Límites declarados** (ADR-0017): `uid(S) = uid(J)` hace el pin del manifiesto tamper-evidente,
no tamper-proof; concordia no tiene durabilidad (reinicio total → `seq` vuelve a 1, el ancla vieja
sigue verificando offline); sin hora ni anclaje Merkle; `event_class` del contrato TELHAR sin clase
para este checkpoint.

---

## 0.4.1 — *sin publicar* · seis defectos que una revisión adversarial encontró en los controles

Todo lo de abajo salió de auditar la rama `assurance/protocolo-tres-caras` el **2026-09-25**
contra `69bcd6a`, con la suite en verde (748/748) y CI en verde sobre el commit exacto. Ninguno
lo detectó una prueba: los seis estaban **en los controles**, que es donde un defecto no tiene
quien lo mire.

El patrón se repite y conviene nombrarlo: un mecanismo se escribe bien, y **lo que decide si
funciona no se comprueba a sí mismo**. Una tabla que se consulta por orden y admite duplicados;
una atestación que enumera extensiones; una cadena de huellas que asume que nadie escribe a la
vez; un tier estático que afirma para siempre algo medido una vez.

**Arreglado**

- **`Ê` afirmaba «sé que no escribe» de tres intérpretes** (`core/effects.py`). `perl` estaba en
  `_ESCRITORES` **y** en `_OPACOS`, y la primera se consulta antes; con clase `en_sitio` y sin
  su bandera, `perl`, `awk` y `sed` salían como LECTURA con `opaco=False`. Como `core/grants.py`
  descarta una concesión `read-only` cuando la orden es opaca, el defecto **invertía su
  criterio**. Medido con la concesión del propio caso de uso del módulo (`sudo *`, `read-only`):

  ```
  sudo systemctl status nginx                        deny    ← lectura de diagnóstico
  sudo journalctl / dmesg / netstat / ss / strings   deny
  sudo perl -e 'unlink "gates/base.py"'              ALLOW   ← borra el juez, como root
  sudo awk 'BEGIN{print "" > "/etc/sudoers.d/x"}'    ALLOW
  ```

  Seis de ocho diagnósticos denegados y las tres escrituras como root permitidas. Ahora hay
  clase `en_sitio_opaco`: sin su bandera **no se derivó nada**, luego `opaco`. `ruff` y `gofmt`
  siguen en `en_sitio` porque formatean lo que se les nombra y no ejecutan programa del usuario.
  Y las tres tablas se comprueban **disjuntas al importar**: la causa raíz era el duplicado, no
  el caso. `tests/adversarial/test_efectos_interpretes.py` (6) — **7 fallos sin el arreglo**.
- **La cadena del diario se rompía con el uso normal** (`core/evidence.py`). `append_event` leía
  la cabeza y escribía sin serializar; el argumento de que `O_APPEND` bastaba es correcto sobre
  los BYTES y no dice nada de la CADENA. Con 12 guardianes concurrentes: **12 eventos escritos,
  cadena rota en la línea 3**, y el motivo emitido acusaba de manipulación — «falta, sobra o se
  movió algún evento» — lo que era concurrencia normal. Una alarma de integridad que salta con
  el uso normal se aprende a ignorar. Ahora leer la cabeza y escribir el eslabón van dentro del
  mismo `flock`, y `MECANISMO_DE_BLOQUEO` lo declara para poder afirmarlo. Medido después: 16
  procesos → 16 eventos, cadena íntegra. De paso, `cabeza()` leía el fichero **entero** en cada
  evento (O(n) en el camino caliente del guardián, sin techo); ahora lee desde el final.
  `tests/adversarial/test_ledger_concurrente.py` (5).
- **La atestación `I6'` no cubría lo que decide** (`core/trust.py`). `inventario_motor` recorría
  sólo `rglob("*.py")`: **73 ficheros, cero de datos**. `roles/registry.json` alimenta
  `capacidades_de()` y produce `DENY` en el guardián desde `da39715` — editarlo cambiaba
  veredictos sin que `deriva_del_motor()` lo notara. La huella se quedó atrás **en el mismo
  commit** que volvió relevante al registro. Ahora cubre `roles/`, `schemas/` y `policies/`
  (78 ficheros, 5 de datos), y la documentación sigue sin moverla.
  `tests/adversarial/test_huella_del_motor.py` (4).
- **Un fallo de auditoría no retenía nada en `claude`** (`core/guard.py`). Con el diario
  inescribible y una escritura que aprobaría: `claude` → `allow`, kiro/gemini/opencode →
  exit 2, `antigravity` → `ask`. Tres respuestas al mismo hecho, y la permisiva era la del
  runtime principal. `_emit_event` argumenta exactamente ese caso —«una aprobación sin registrar
  quedaba idéntica a una registrada»— y el arreglo estaba en `_main_antigravity` y no en
  `main()`. Ahora los dos dialectos estructurados responden `ask`: el trabajo no se pierde y lo
  decide quien puede arreglar el diario. `tests/adversarial/test_auditoria_interrumpida.py` (4).
- **Una concesión `read-only` concedía sin verificar** (`core/grants.py`). Con `efectos=None` la
  comprobación se saltaba entera, contra el principio que el propio módulo defiende: «no poder
  demostrar que no escribe no es haber demostrado que no escribe». Hoy `decide_command` siempre
  los pasa, así que el camino real estaba cubierto; una firma que concede por omisión sólo
  espera a que alguien la llame de otra forma. Dos pruebas existentes fijaban ese `fail-open` al
  omitir el dato; **se corrigieron las pruebas, no el criterio**.
- **`verify` indicaba una bandera que no acepta** (`core/report.py`). La puerta imprimía
  `… y N más (use --verbose)` y `refuto verify --verbose` sale con **64**: `--verbose` es global
  y va antes del subcomando. Ahora se imprime la orden entera.

**Añadido**

- **`scripts/check_mediciones.py`**, y CI lo ejecuta. Las cifras ESTRUCTURALES del README ya
  tenían vigilante (`check_wiring`, `check_citas`) y cuadraban las siete; las de CORRIDA no, y
  son las que se citan como `E3`/`E4`. Medido: la tabla declaraba **685 pruebas y 13 controles
  con fecha del propio día**, cuando eran 748 y 14 — el commit que las puso al día (`bf9f061`)
  fue seguido de cinco que añadieron 730 líneas de pruebas sin tocarla. No comprueba tiempos:
  dependen de la máquina, y un control que falla por motivos que no son el defecto se desactiva.
- **La deuda de `verify` se declara puerta a puerta** (`DEUDA_DECLARADA` en
  `scripts/preflight.py`). `verify` estaba en `INFORMA` con el motivo «deuda declarada del
  proyecto, no de este cambio»; el motivo era cierto —`git blame`: los 18 hallazgos de
  `G-SECURITY` vienen de `e28249c`, en `main`— y **nada lo comprobaba**. Un tier estático afirma
  para siempre algo medido una vez. Ahora `verify` es `BLOQUEA` y perdona sólo las ocho puertas
  con deuda escrita: una puerta nueva en rojo retiene el empujón. Verificado en los dos
  sentidos. Hoy ningún control usa `INFORMA`, y el módulo lo dice en vez de dejar un tier que
  parece en uso.
- **El control `datos-personales` cubre la norma que cita.** Comprobaba `/Users/…` y tres
  dominios de correo personal, y se reportaba con ese nombre; `AGENTS.md` prohíbe además correos
  corporativos, hosts internos y direcciones privadas. Un alcance declarado mayor que el medido
  es un `PASS` que afirma de más. Ampliado a correo de cualquier dominio (salvo los de ejemplo y
  los `noreply` de agentes), RFC 1918 y enlace-local, y sufijos internos. `.local` se dejó
  **fuera**, medido: con él, **47 coincidencias y cero hosts** — `settings.local.json` (44),
  `hooks.local.json` (2), `.env.local` (1). Sobre el árbol rastreado el resultado sigue siendo
  cero ficheros: ampliar no costó ninguna excepción.

**Propuesto, no aplicado** — `gates/**` está protegido por la propia política, así que lo aplica
una persona:

- **`G-SECURITY` aprueba con la herramienta caída**, y su `measure` afirma haberla usado.
  Ejecutado sobre un espacio limpio con `trivy` sin poder bajar su base: `status: PASS`,
  `measure: … herramientas: gitleaks, syft, trivy`, `obs: SBOM generado: 0 componentes`. Tres
  defectos: el umbral sólo distingue ausente de presente y no cubre *caída*; un SBOM de cero
  componentes aprueba contra «un ámbito vacío nunca aprueba»; y `measure` se construye con
  `shutil.which()` —por estar instalada, no por haber funcionado—, así que **la evidencia
  escrita afirma una cobertura que no hubo**. Que es olvido y no criterio lo demuestra el propio
  fichero: `syft` sí pone `blocked = True` al fallar, y las otras dos no. Parche verificado con
  `git apply --check` y ejecutado sobre una copia (`PASS` → `BLOCKED`):
  [`docs/remediation/g-security-aprueba-con-la-herramienta-caida.md`](docs/remediation/g-security-aprueba-con-la-herramienta-caida.md).

**Cerrado después, y es la otra mitad de la retractación.** Los tres arreglos de arriba que
tocan `scripts/preflight.py`, `core/report.py` y `scripts/check_mediciones.py` se entregaron
**verificados a mano y sin una sola prueba**. Es decir: el trabajo consistió en señalar
controles que nadie vigilaba y se entregó añadiendo controles que nadie vigilaba. Un guion de
verificación ejercitado sólo en el caso bueno no ha demostrado lo único que importa de él —que
**sabe decir que no**—, que es el mismo criterio que `scripts/mutate_probe.py` se aplica a sí
mismo con sus controles negativos `NC1`/`NC2`.

- **`tests/unit/test_preflight_criterio.py`** (15) fija los bordes que una corrida real no
  produce cuando uno quiere: puerta nueva en rojo, ámbito vacío, `NOT_APPLICABLE`, deuda ya
  saldada, y que toda entrada de `DEUDA_DECLARADA` traiga motivo y nombre una puerta que
  existe. Para poder probarlo sin pagar 40 s de puertas, el criterio se separó en
  `clasificar_puertas()`. Dos pruebas nuevas cazaron defectos reales durante su propia
  escritura: que `check_mediciones.py` no estaba rastreado por git —un control que no se publica
  no protege a quien clona— y que el fichero de casos disparaba el detector que prueba (resuelto
  partiendo los literales, como ya hace `tests/fixtures/__init__.py`, en vez de gastar la
  primera entrada de `_PERSONALES_PERMITIDOS`).
- **`tests/unit/test_next_ejecutable.py`** (5) comprueba que la orden que imprime una puerta la
  acepta el parser REAL de refuto, no que el texto sea uno concreto. `core.envelope.Siguiente`
  ya exigía esto del campo `do` —«una orden ejecutable, no una descripción»— y el texto que lee
  una persona no estaba cubierto por nada.
- **`tests/unit/test_check_mediciones.py`** (8), con el control negativo que faltaba: que el
  guion detecte una cifra falsa, y que una afirmación DESAPARECIDA no se dé por buena — el modo
  de fallo silencioso, donde «no hay problema» sería indistinguible de «ya no se comprueba
  nada».

**Y el hallazgo que quedaba en `E1` se midió, y era real** (`core/mcp_server.py`). El
`workspace` lo aporta el modelo y `refuto_verify` escribe. Medido sobre un directorio recién
creado, fuera de todo espacio gobernado:

```
.harness/evidence/ledger.jsonl · sbom.json · ver_edb734a4c5f14c66.json
```

No es destrucción ni exfiltración: es escritura **no solicitada fuera del espacio**, y la
doctrina del producto sobre eso ya estaba escrita en `external_write_allow` —fuera del espacio
sólo se escribe en raíces declaradas—. Esta superficie la rodeaba por no preguntarse cuál es el
espacio: el módulo declaraba «no escribe lo que gobierna» y decía *qué* no escribe, no *dónde*.
Ahora `_argv_de` exige que el destino sea la raíz desde la que se lanzó el servidor o un espacio
que ya tenga `.harness/`. Es el criterio más estrecho que no cierra ningún uso real —verificar
un directorio que nunca fue un espacio deja casi todas las puertas en `BLOCKED` y no informa de
nada— y se comprueba en `_argv_de`, por donde pasan las siete herramientas, para que no dependa
de que nadie añada mañana otra que escriba. `tests/adversarial/test_mcp_workspace.py` (8).

**Medido tras los cambios** — `804/804` pruebas (1 omitida, sólo Windows) y
`preflight PASS · 15 controles`, 2026-09-25, macOS arm64 (Darwin 25.4.0), Python 3.14.6.

Y ya no es `single-host`: corrida [36186362072](https://github.com/osvalois/refuto/actions/runs/36186362072)
sobre `cc7278a`, `ubuntu-latest`, matriz 3.10 y 3.13, **5 trabajos en verde** —incluido el
preflight completo y las puertas sobre el espacio de ejemplo—. Los siete commits van en el
PR [#6](https://github.com/osvalois/refuto/pull/6).

**Lo que sigue sin estar, y no lo cierra un agente.** `G-PR` continúa en `FAIL`: ninguno de los
45 commits cita un requisito, y **no se inventó ninguno**. El repositorio no tiene documento de
requisitos —`G-TRACE` está `BLOCKED` exactamente por eso—, así que escribir `REQ-001` en un
subject habría hecho pasar la puerta citando algo inexistente. Eso es mover la puerta, no
pasarla, y es el fraude que este programa existe para impedir. Cerrarlo de verdad pide un
documento de requisitos, que es otro trabajo. `G-HUMAN` sigue en `BLOCKED` por las cinco
revisiones sin registrar, que es lo que el PR viene a pedir.

---

## 0.4.0 — *sin publicar* · la política se hereda, y la evidencia dice cuál decidió

`VERSION` sigue en `0.3.0`: esto describe la rama `assurance/identidad-canonica-y-falsacion`,
no una publicación.

La capacidad nueva es una sola: **una política puede declarar `extends` y refinar a su padre**,
en la cadena `refuto → cliente → proyecto`. Lo demás son defectos encontrados al construirla y
al intentar falsarla — varios de ellos en los propios instrumentos de medida, que es de donde
salieron los peores.

**Añadido**

- **Refinamiento monotónico de política** (`core/refinement.py`), con la invariante
  `restricciones(hijo) ⊇ restricciones(padre)`. No es `{**padre, **hijo}`: un merge deja que el
  hijo SUSTITUYA cualquier clave, y sustituir es relajar cuando la clave es una restricción.
  Medido: con un merge ingenuo **los 10 ataques** de `tests/adversarial/test_monotonia.py`
  sobreviven; con `refinar()`, los 10 se rechazan. Las reglas: `ACUMULA` (unión —
  `protected_paths`, `secret_read_deny`, `command_deny`, `command_ask`, `network_rules`),
  `REDUCE` (sólo estrechar, por cobertura demostrada — `writable_paths`,
  `external_write_allow`), `ENDURECE`
  (`block_secret_content`), `MODO` (`default_modes`) y `PROPIO` (`schema`, `version`). Ningún
  campo de `Policy` puede quedarse sin regla: **el módulo no se importa si falta alguna**.
- **Identidad de política encadenada.** `efectivo = sha256(padre.efectivo + "|" + digest)`. Dos
  políticas con el mismo texto y distinto padre no son la misma política. Los comentarios
  (`_que_es`, `_medido`) se excluyen del digest: si contaran, editar una nota invalidaría la
  identidad de todos los que heredan y nadie volvería a escribir notas.
- **El diario cita la política que decidió.** Cada evento `policy/decision` lleva
  `policy_digest` con la identidad **efectiva**. Con herencia, «qué regla denegó» deja de bastar:
  la regla pudo venir del cliente, y el cliente pudo cambiar después.
- **Alta que nace heredando**: `refuto init --extends RUTA [--anchor]` escribe un hijo de cuatro
  claves (cinco con ancla) en vez de copiar la norma entera. `refuto policy base` emite la capa 1
  por la salida —no la escribe: su sitio es `policies/base.json`, que la política protege, y
  materializar la norma de la que cuelgan todos los clientes es acto de persona.
  `refuto policy refine [--json]` muestra la política efectiva y su identidad.
- **`schemas/policy.schema.json`**, el contrato de política publicado, con
  `tests/contract/test_policy_schema.py` que lo contrasta contra los documentos que el programa
  produce de verdad. Hacía falta porque `scripts/check_schemas.py` comprueba que un esquema cae
  en el subconjunto soportado y **no valida ni una instancia**: un contrato que nadie contrasta
  es documentación.
- **`examples/tres-capas/`**, estructura de referencia validada ejecutando el guardián real, con
  los dos controles que impiden cerrarla con un «deniega todo».
- **Identidad tipada de ejecución** (`core/model.py`): `new_id(kind)` y `kind_of(id)` sustituyen
  a cuatro acuñadores independientes de `run_<hex>`.
- **Sonda de mutación con testigo declarado** (`scripts/mutate_probe.py`): una mutación sólo
  cuenta como muerta si cayó **la prueba que se declaró que la vigilaba**. Estados `MUERTA`,
  `MUERTA_INCIDENTAL`, `MUERTA_ESTRUCTURAL`, `MUERTA_SIN_TESTIGO`, `VIVA`, más dos controles de
  calibración. Un «6/6 MUERTAS» anterior era hueco: dos morían por una prueba de fin de línea.
- **Centinela del árbol y comprobador de citas** (`scripts/tree_sentinel.py`,
  `scripts/check_citas.py`): 30 citas `fichero::símbolo` resuelven, y una escritura ajena al
  árbol durante una medición se detecta en vez de contaminarla.

**Añadido — un vocabulario, tres consumidores** (2026-09-24)

- **`harness.envelope/v1`** (`core/envelope.py`, `schemas/envelope.schema.json`, ADR-0015): el
  sobre que toda orden emite con `--json`. Lo que se unifica es el sobre —quién responde, con qué
  estado, sobre qué espacio, con qué procedencia y **qué toca después**—; la carga útil de cada
  orden viaja intacta bajo `payload` con su propio contrato. Medido antes de tocar nada: `--json`
  en **11 de 24** órdenes, **20** contratos `harness.*/vN` emitidos y **3** publicados, y ni un
  helper común de emisión — veinte `json.dumps` en línea, que es la razón estructural de que
  hubiera veinte formas.
- **El código de salida lo deriva el estado**, nunca se elige a mano. El defecto que cierra:
  `refuto context --json` devolvía **2** —«no se pudo comprobar»— con la salida completa y válida
  en stdout. Para una persona es invisible; en CI, `cmd && siguiente` no encadena nunca. La tabla
  es deliberadamente gruesa (seis estados, cuatro códigos) y el contrato lo dice: `status` es
  autoritativo, `exit` es para encadenar. `core.envelope` no se importa si un estado se queda sin
  código.
- **`next[]` es contrato, no cortesía.** Un estado que no aprueba **sin un solo `next` levanta
  `ValueError` en la orden que lo cometió**. Viene medido: un agente al que se denegó su
  directorio de entregables, sin que nada le dijera cuál usar, se llevó 9,2 GB a `/tmp`. Cada
  paso declara `why`, una orden `do` **ejecutable** y `who` ∈ `persona | maquina | agente`, donde
  `maquina` significa idempotente y sin decisión.
- **Con `--json`, stdout lleva sólo el sobre.** `main()` captura la salida humana y la reencamina
  a stderr. Así no hay cientos de guardas `if not opts.json:` —la que se olvide rompe el
  protocolo en silencio— y el texto no se pierde. Una orden aún sin migrar se comporta
  exactamente como antes: la migración es orden a orden.
- **Órdenes migradas**: `doctor`, `status`, `verify`, `probe`, `mcp`, `inventory`, `upgrade`. Las
  cuatro primeras y `upgrade` ganan además `--json`, que no tenían.
- **`payload_of(doc)`**, el puente de migración en una función: acepta el sobre y la forma suelta
  anterior, para poder migrar emisor y consumidor en commits distintos. Ya lo usan
  `scripts/gate_summary.py` y `scripts/check_probe_honesty.py`, que es lo que lee
  `.github/workflows/refuto.yml`.

**Añadido — el monitor de referencia gana un sujeto, y el privilegio se parametriza** (2026-09-25)

El control de acceso es una relación ternaria `(sujeto, objeto, operación)` y refuto decidía
sobre una binaria: el hecho normalizado tenía siete campos y ninguno era el sujeto. Consecuencia
matemática, no de implementación: **todo agente en todo rol tenía autoridad idéntica**.

- **El canal de lectura, que estaba sin mirar.** `secret_read_deny` se aplicaba en
  `decide_write` (escrituras) y en `adapters/claude.py` (capa del agente, sobre `Read`). El
  guardián engancha `Bash`, así que `cat .env` salía `allow` y `cp .env ~/.claude/…/memory/` —que
  **sobrevive a la sesión**— también. Y el dato ya estaba: `Efectos.lecturas` se poblaba y
  `decide_command` tenía tres referencias a `escrituras` y **cero** a `lecturas`. Ahora leer una
  credencial es `ask` —un `deny` duro se rodea con `python3 -c`, que es opaco, y entonces el canal
  deja de mirarse— y la **combinación** lectura-de-credencial + escritura-fuera-del-espacio es
  `deny`: no tiene lectura legítima, y que el destino esté en `external_write_allow` no lo cambia.
- **El sujeto** (`core/capabilities.py`). 22 roles declaraban 10 restricciones cuyos únicos
  consumidores las imprimían en el informe bajo «No puedes:». **Diez capacidades por veintidós
  roles, aplicadas por cero líneas de código.** Y peor, en la propia puerta: `G-ROLES` declara en
  su umbral «restricciones **aplicables**» y las contrastaba contra `KNOWN_CONSTRAINTS`, que es el
  diccionario de **prosa** del informe — «no sabe aplicar» significaba «no tengo una frase en
  español para describirla». Ahora se valida contra `capabilities.CONOCIDAS` = aplicadas ∪
  declaradas no observables **con motivo**; la tercera categoría ya no se puede expresar. Reparto:
  5 aplicadas, 5 no observables. Una de ellas, `destructive_requires_approval`, es no observable
  **porque sería una relajación**.
- **Elevación parametrizada** (`core/grants.py`). `command_deny` colapsaba cuatro dimensiones
  —privilegio, destrucción, alcance externo, integridad de suministro— en una lista plana con dos
  verdictos, así que `sudo cat /etc/shadow` y `sudo systemctl status` eran la misma regla. Una
  concesión declara `roles × hosts × commands × effects × expires × evidence`, se evalúa **antes**
  de `command_deny` —como `writable_paths` va antes de `protected_paths`— y `effects: read-only`
  se **verifica contra `Ê`**: si la orden escribe, o si es **opaca**, la concesión no aplica. Lo
  que impide que sea un agujero no es un campo que alguien deba comprobar: la concesión vive en
  `.harness/policy.json`, que la política protege, así que un agente no puede concederse
  privilegio a sí mismo.
- **El informe de sesión anuncia las concesiones vigentes** para ese rol en esa máquina. Sin eso
  el mecanismo existe y nadie lo usa: un agente que no sabe que tiene una concesión se comporta
  como si no la tuviera, y el camino declarado se queda sin usar mientras el atajo opaco sigue
  ahí. No se listan las caducadas ni las de otro host — prometer autoridad que no hay es lo peor
  que puede hacer un informe que se toma por cierto el resto de la sesión.
- **Dos reglas de monotonía nuevas**, porque `core/refinement.py` no se importa hasta que un campo
  declara la suya: `ACUMULA_MAPA` (unión clave a clave, para las capacidades — en negativo
  precisamente para que la unión sea la operación correcta) y `REDUCE_LISTA` (el hijo sólo retira
  registros enteros, por contenido canónico: comparar «anchura» entre concesiones exigiría decidir
  inclusión entre globs, que es lo que ADR-0014 evita).
- **`core.trust.RAIZ_NO_ACOTA`**, una excepción y sólo una. Con `REDUCE_LISTA` y la raíz del motor
  vacía, **ningún espacio podía declarar ninguna concesión nunca** — la misma trampa que ADR-0014
  documenta para `writable_paths`, escrita otra vez. La salida no es clasificar el campo como
  `PROPIO`, que dejaría a un proyecto aflojar lo que su cliente apretó: es reconocer que la raíz
  del motor **no es un cliente** y no puede enumerar las necesidades operativas de espacios que no
  conoce. Una prueba la fija en exactamente un campo para que no crezca en silencio, y la
  monotonía entre capas reales queda intacta.

Lo que **no** se afirma: `HARNESS_ROLE` es una variable de entorno, así que atenúa por rol
DECLARADO y no por principal criptográfico; `Ê` sigue incompleto (`tar`, `python3 -c`); la
contención de directorios es de un nivel (medido: 0,08 ms una lectura simple, 2,94 ms listando 43
entradas); y el entorno se sigue heredando entero, que es la Capa 4 y está propuesta sin código.
Diseño completo, alternativas descartadas y tradeoffs: ADR-0016.

**Corregido — nombres de producto y un inventario de credenciales en un repositorio público**
(2026-09-25)

Una retractación, y de las que importan. Al añadir `secret_env_deny` metí en la lista de fábrica
**once nombres concretos de servicios** —los proveedores de nube y de modelos más habituales— y,
en un comentario de `core/policy.py`, el inventario de qué credenciales había en la máquina donde
lo medí, **incluida una con el nombre de un cliente**. Se empujó a un repositorio público.

No se expuso ningún valor. Se expuso el **mapa**: de qué servicios hay credenciales y en qué
máquina. Para alguien hostil eso es casi tan útil, y en un producto de gobierno la asimetría es
inaceptable — el control estaría publicando parte de lo que existe para proteger. `AGENTS.md` ya
lo prohibía en prosa desde el principio.

- **La lista pasa a ser puramente estructural** (`*_KEY`, `*_TOKEN`, `*_SECRET`, `*_PASSWORD`…):
  13 patrones de forma en vez de 28 con nombres dentro. **No pierde cobertura**, comprobado uno a
  uno: los once nombres ya los cubría un patrón. Y gana — el enfoque estructural alcanza servicios
  que no existían al escribirlo, que es justo lo que una lista de marcas no puede hacer, porque
  envejece en cuanto alguien contrata un proveedor nuevo. Medido: `*_KEY` no añade **ni un** falso
  positivo sobre un entorno real de 70 variables.
- **Control nuevo en el preflight: `nombres-de-producto`.** La regla existía en prosa y no la
  comprobaba nada sobre el código — el control de datos personales miraba rutas y correos. Un
  control que depende de que quien escribe se acuerde no es un control. Busca
  `<MARCA>_…_<SUFIJO_DE_CREDENCIAL>` sobre el árbol rastreado, con cuatro ficheros declarados
  legítimos y su motivo (`core/provider.py` existe para reconocer esas variables; sin nombrarlas
  no hay nada que reconocer).
- **Por qué ese patrón y no «cualquier mención de una marca»:** la primera versión del control
  marcaba cualquier aparición y dio **28 ficheros** —`gemini` es un runtime soportado y se nombra
  en todas partes, con razón—. 28 hallazgos sobre 0 defectos es la definición de un control que
  se desactiva en una semana. Afinado al defecto que de verdad hubo: **5 ficheros, y uno era el
  mío**.
- Los ejemplos de comentarios y pruebas usan ahora una forma inventada (`MI_SERVICIO_API_KEY`),
  que es lo que `AGENTS.md` prescribe para todo lo demás.

**Lo que esto NO deshace:** los nombres están en el historial publicado de `f045aa4`. Reescribir
historia publicada exige `git push --force`, que la política de este espacio rechaza; queda como
decisión de una persona, con la alternativa de rotar lo que se nombró.

**Añadido — la credencial que vive en una variable, no en un fichero** (2026-09-25)

Medido en el entorno de una sesión gobernada real: **70 variables y 7 con forma de credencial**, todas legibles con un `printenv`. El fichero `.env` vigilado y el mismo secreto en
`$MI_SERVICIO_API_KEY`, libre.

- **`secret_env_deny`** (`ACUMULA`) compara el **nombre** de la variable, nunca el valor: mirar el
  valor de cada una para decidir si es un secreto obligaría a leer todos los secretos para
  protegerlos. Se consulta en el MISMO canal de lectura que las rutas, porque
  `printenv MI_SERVICIO_API_KEY` y `cat .env` son la misma pregunta por dos caminos.
- **La vía a granel, que es la fácil.** `env`, `printenv`, `set` no declaran ninguna lectura
  —`efectos("env").lecturas == set()`, no hay argumento que derivar— así que se enumeran. Sólo se
  pregunta si el entorno tiene de verdad alguna variable con forma de credencial: en una máquina
  limpia `env` es inofensivo y preguntarlo sería ruido. `env FOO=1 orden` no es un volcado. Y
  `env > /tmp/claude-x/todo` es `deny`: la redirección rompía la comprobación de «sólo banderas»
  y salía `allow`, que era el volcado del entorno entero a un fichero que la política abre.
- **La curación de la lista ES el trabajo.** Un sondeo con `SESSION|AUTH|KEY` marcaba
  `SSH_AUTH_SOCK` —la ruta de un socket, y quitarla rompe el agente de ssh—, `TERM_SESSION_ID` y
  `HARNESS_SESSION`, que es de refuto. Un detector que marca lo normal enseña a ignorarlo, y
  entonces deja de proteger de lo que sí.

**Corregido en ADR-0016 — una pieza que yo mismo propuse y NO es implementable** (2026-09-25)

El ADR proponía «`${secreto:NOMBRE}` resuelto en el punto de ejecución». No se puede hacer aquí, y
no por coste: el contrato del guardián es `{allow, deny, ask}` en los seis runtimes
(`core/guard.py:17-23`) y un gancho `PreToolUse` **no reescribe la orden**. refuto es un monitor
en el canal de órdenes, no un ejecutor, así que no hay punto donde sustituir. Fue un error de
frontera: describí una capacidad de un ejecutor en el documento de un monitor. Lo que sí controla
refuto es el entorno que ENTREGA —`core/session.py` lanza al agente con `env=`— y eso queda
propuesto, porque retirar una variable puede romper una sesión que la necesita y ese riesgo lo
decide quien opera el espacio.

**Añadido — `scripts/preflight.py`, un solo sitio donde consta qué hay que cumplir** (2026-09-25)

- **13 controles con el vocabulario de seis estados** y la regla que los ordena: **una
  herramienta ausente da `BLOCKED`, nunca `PASS`**. No es teoría — el 2026-09-24 se midió
  `G-SECURITY` aprobando con `trivy` caído. Emite el sobre `harness.envelope/v1` con `--json`,
  así que CI y un agente lo leen sin caso especial, y el código de salida lo deriva el estado.
- **`BLOQUEA` frente a `INFORMA`, y la diferencia se declara.** `refuto verify` está en
  `INFORMA` porque sus dos puertas en rojo son deuda del proyecto y no de un cambio concreto: un
  preflight que nace en rojo se desactiva con `--no-verify`, y entonces no protege de nada.
- **`--excepto CONTROL` declara lo que no cubrió** en vez de castigarlo. La primera versión tenía
  un `--rapido` que omitía la suite y devolvía `BLOCKED` a propósito; el instinto era correcto y
  la herramienta equivocada, porque en CI la suite la ejecuta otro trabajo y castigar la omisión
  obligaba a duplicar ~200 s o a no usar el guion en CI. Lo omitido viaja en `payload.skipped` y
  en un `next`.
- **Si falta una herramienta, el paso siguiente es INSTALARLA.** Decía «`ruff` no está en el
  PATH» y proponía `ruff check .` — la orden que acababa de fallar. Ahora propone
  `brew install ruff` con turno `persona`. Es la misma regla que el sobre aplica con `next`,
  aplicada al propio preflight.
- **El gancho `pre-push` lo ejecuta.** Antes hacía **una** cosa —impedir un empujón a `main`— y
  no comprobaba nada, así que «pasó el preflight» no significaba nada y lo primero que se caía
  era el runner, con el commit ya publicado. Se omite con `HARNESS_SIN_PREFLIGHT=1`, explícito
  por el mismo motivo que `--no-verify`.
- **Trabajo `calidad` en CI**, que ejecuta **el mismo guion** con `ruff`, `bandit`, `actionlint`
  y `gitleaks` de versión anclada. Nació porque `check_wiring.py` se puso en rojo al añadir el
  preflight —«un guion que existe y que CI no ejecuta es una comprobación que nadie corre»—, que
  es exactamente lo que esa puerta existe para hacer.
- **Corregido en el gancho una afirmación que dejó de ser cierta**: decía que la protección de
  rama no estaba disponible, con su medición de HTTP 403 del 2026-09-23. La medición sigue siendo
  cierta y ya no describe la situación — el repositorio pasó a público el 2026-09-25 y las reglas
  de rama sí están disponibles. Se declara, porque es mejor que el gancho: no se salta con
  `--no-verify`.

**Añadido — criterio de análisis estático, medido antes de elegirlo** (2026-09-25)

- **`ruff` en `pyproject.toml`**, con `select = ["F", "E9", "B904", "B905"]` y el motivo de cada
  exclusión. Medido sobre este árbol: `F,E9` → 0 · `F,E4,E7,E9` → 45 · `F,E,W` → **3.890**. Se
  elige el conjunto que está verde de verdad y señala defectos, no estilo: un criterio que nace
  con 3.890 hallazgos no se arregla, se desactiva. `E702` y `E741` quedan fuera porque el punto y
  coma y los nombres cortos son el estilo compacto deliberado de este código.
- **49 defectos reales corregidos** que ese criterio encontró: 39 importaciones sin usar, 6
  f-strings sin interpolación, 3 variables locales muertas, 1 redefinición. Más `B904` (perdía el
  encadenado de excepciones en `core/refinement.py`) y `B905` (un `zip` sin `strict` en
  `core/session.py`, donde las dos secuencias ya se habían comprobado del mismo largo).
- **`bandit` con seis supresiones declaradas, cada una con su motivo.** Sin ellas daba **70
  hallazgos y cero defectos reales**: 61 de la familia `subprocess` —que es literalmente el
  trabajo de refuto—, 5 de `B105` disparando sobre `PASS = "PASS"` y sobre los **nombres** de
  variables de entorno, y 2 de `B108` sobre `/tmp/claude-*/**`, que es un patrón de política. Con
  las supresiones queda en 0 y sirve para lo que venga después.
- **Endurecido el parseo de XML que recibe entrada ajena.** `bandit` señaló `B314` en
  `scripts/check_diagram_assurance.py`, que parsea ficheros del disco — y en CI esos ficheros
  llegan dentro de un PR, es decir entrada no confiable en un repositorio público.
  `xml.etree.ElementTree` no resuelve entidades externas (XXE no aplica) pero sí expande
  entidades internas, que agotan memoria con un fichero de pocos kilobytes. Se rechaza `DOCTYPE`
  y `ENTITY` **antes** de parsear: mirarlo después sería mirarlo después del daño. Los dos avisos
  del generador se declaran `# nosec` con su motivo — parsea lo que él mismo acaba de generar.
- **Comprobador de datos personales**, que aplica la regla de `AGENTS.md` al árbol rastreado. Era
  una regla escrita y sin nada que la comprobara, y el repositorio pasó a público. Su lista de
  excepciones está **vacía y medida**. La primera versión incluía `/home/…` y marcó dos ficheros
  de prueba cuyas rutas son `/home/persona/Documentos` — exactamente los marcadores genéricos que
  la regla **prescribe**; un detector que marca el cumplimiento de la norma enseña a ignorarlo.

**Añadido — `refuto mcp-serve`, refuto como servidor MCP stdio** (2026-09-25)

- **Siete herramientas de sólo lectura** (`core/mcp_server.py`): `refuto_doctor`,
  `refuto_status`, `refuto_verify`, `refuto_probe`, `refuto_mcp_check`, `refuto_inventory`,
  `refuto_upgrade_plan`. Cada una devuelve el sobre `harness.envelope/v1` en
  `structuredContent` y un resumen legible en `content`. No reimplementa nada: invoca
  `refuto.main(argv + ["--json"])`, así que si `verify` cambia su veredicto, esta boca lo dice
  al día siguiente sin tocar el archivo. Es el motivo de haber construido el sobre primero.
- **Tres cosas que esta superficie no hace, y son contrato probado**
  (`tests/adversarial/test_mcp_server.py`, 23 pruebas): no ejecuta órdenes arbitrarias —el
  `argv` sale de una tabla fija y el modelo sólo aporta una ruta y booleanos validados, sin
  concatenación de cadenas en ninguna parte—; no escribe lo que gobierna —ni `--apply`, ni
  `--force`, ni `wire`/`unwire`, ni `install`; `upgrade` se expone sólo como plan—; y no gasta
  dinero —`--deep` no se expone, porque el sondeo profundo envía un prompt de pago cuyo coste no
  está medido—. La última red comprueba el `argv` **completo**, no los argumentos de entrada: si
  alguien añade mañana una entrada con una bandera de escritura, se para ahí.
- **`isError` es del protocolo, no del veredicto.** Un `verify` que devuelve `FAIL` es una llamada
  que funcionó e informa de que el espacio no cumple; marcarla `isError` haría que el cliente la
  tratara como fallo del servidor y, según el cliente, la reintentara o la ocultara. El veredicto
  viaja en `structuredContent.status`, que tiene seis valores porque dos no bastan.
- **Habla las dos revisiones**: `server/discover` (2026-07-28, con `supportedVersions` y la
  identidad en `_meta`) y `initialize` (2025-06-18). La primera versión emitió
  `protocolVersions` y un `serverInfo` suelto: el cliente de refuto lo alcanzaba y listaba las
  siete herramientas, y devolvía `protocol_versions: []` y `server_info: {}` — un servidor que
  responde y del que no se puede afirmar qué revisión habla. Se corrigió contra
  `docs/research/mcp.md`. **El cliente propio de refuto lo interroga en la suite**, que es lo que
  convierte esa simetría en una prueba y no en una coincidencia.
- **No se cae por una línea ilegible.** Un servidor que muere ante el primer mensaje malo obliga
  al cliente a distinguir «se cerró» de «no entendió», y no puede: lo que ve es un descriptor
  cerrado. Se responde el error y se sigue escuchando.
- **stdout es sólo protocolo**, y el informe humano no se vuelca al log en cada llamada: 35
  líneas por invocación de `doctor` es ruido en un canal que los clientes MCP muestran como log
  del servidor. Se conserva y viaja **dentro del error** cuando la llamada falla, que es cuando
  es lo único que explica la causa.

**Corregido — la procedencia de toda la evidencia declaraba la versión equivocada** (2026-09-25)

`core/model.py` llevaba `VERSION = "0.2.0"` a fuego mientras el fichero `VERSION` decía `0.3.0`.
Dos fuentes para el mismo hecho, y la que se separó sin avisar era la que **firma toda la
evidencia**: `provenance()` la pone en `harness_version`. Comprobado en un artefacto real,
`.harness/evidence/ver_*.json` → `harness_version: 0.2.0` con el motor en `0.3.0`. Para un
producto cuya tesis es que la evidencia se puede falsar no es cosmético: es la cifra con la que
alguien reproduciría la medición, y apuntaba al sitio equivocado — y `refuto upgrade` ya leía el
fichero, de modo que la herramienta sabía la versión correcta y la escribía mal. Ahora se deriva
del fichero, con `importlib.metadata` como respaldo cuando va instalada como paquete, y
`desconocida` si no se puede leer: una procedencia que miente es peor que una que se declara
ausente, porque la segunda se nota. Fijado en `tests/contract/test_result_contract.py`.

**Corregido — `pip install .` ensuciaba el índice de git** (2026-09-25)

`.gitignore` sólo excluía `__pycache__/`, así que `build/` (936 KB) y `refuto.egg-info/` (28 KB)
quedaban listos para colarse en el siguiente commit de cualquiera que ejecutara `pip install .` o
`python -m build` — que `pyproject.toml` invita a hacer. Se descubrió midiendo justo eso.

**Corregido — códigos de salida que afirmaban lo que no constaba** (2026-09-24)

- **`refuto mcp` devolvía 1 con `NOT_APPLICABLE`**, es decir «algo está mal», para un espacio que
  legítimamente no declara MCP — mientras la propia puerta dice «no es un aprobado: es que la
  puerta no tiene sujeto aquí». Ahora lo proyecta la tabla.
- **`refuto verify` con cero puertas ejecutadas salía con 0.** Un ámbito vacío aprobando, que es
  lo que este programa existe para no hacer; la regla estaba escrita para las suites y no se
  aplicaba a la verificación. Igual en `refuto probe`, donde `all(...)` sobre una lista vacía
  daba `True` y la sonda salía con 0 sin haber medido nada.
- **`refuto upgrade` en seco salía con 0**, indistinguible de «al día». Ahora `BLOCKED` cuando
  queda trabajo.
- **`refuto status` con evidencia ilegible salía con 0.** Ahí `status` no informa de un estado:
  declara que no lo sabe. Ahora `INCONCLUSIVE`. En todo lo demás conserva `PASS`, porque cambiarlo
  rompería a quien encadena `refuto status && …`; lo pendiente viaja en `next`.
- **Tres instrucciones para el mismo hueco.** Ante un lock ausente, `doctor` decía
  `refuto init`, la puerta G-LOCK decía `refuto lock init` y el índice de la ayuda omitía `init`.
  Ahora el remedio sale de **una** tabla, que alimenta a la vez el texto humano y `next` — y por
  tanto no pueden divergir. Además dice de quién es el turno: anclar un origen inmutable es acto
  de persona, no una orden que se lance sola.

**Corregido — actualizar dejaba la mitad sin actualizar** (2026-09-24)

- **`upgrade --apply` sólo regeneraba el lanzador de Claude.** Un espacio cableado para
  Antigravity o para Kiro salía con punteros al motor viejo y el mensaje decía que se había
  actualizado. Ahora se regeneran todos los runtimes que el espacio tenga cableados.
- **La deriva de la norma no se medía, y la conclusión obvia era falsa.** `upgrade` no toca la
  política por diseño, de donde parecía seguirse que ninguna corrección de la norma base llega a
  un espacio instalado. **Falso en la mitad que importa**, medido: `Policy.load` compone toda
  política con la raíz del motor y `protected_paths` ACUMULA, así que una protección NUEVA se
  propaga sola, sin `upgrade` y aunque el fichero del espacio no la declare. Lo que no se propaga
  es la EXCEPCIÓN —`writable_paths` es `REDUCE` y manda la lista del hijo—, de modo que un espacio
  que declaró `.harness/memory/**` deja a sus repositorios hijos sin memoria de agente **y no se
  entera**: no es un agujero, es más estricto, y por eso ninguna puerta lo señalaba. Ahora
  `_deriva_de_norma` lo mide y `upgrade` lo nombra con su turno. Las dos mitades quedan fijadas
  por separado en `tests/selftest/test_propagacion_de_norma.py`; juntarlas en una sola afirmación
  es exactamente el error que se cometió al razonarlo sin medirlo.

**Corregido — lo que salió de auditar un espacio multi-repo real** (2026-09-24)

Los cinco defectos de abajo se midieron en un mismo espacio gobernado cuya raíz no es
repositorio y cuyos dos hijos sí. El síntoma de partida era «el arnés sólo deja trabajar en
`/tmp`»; ninguno de los cinco era eso, y los cinco eran reales.

- **Las protecciones sólo cubrían la RAÍZ.** `DEFAULT_PROTECTED` estaba anclado al primer nivel,
  así que en un espacio multi-repo el agente podía reescribir el guardián, la política y la
  evidencia de cada hijo:

      Write  .harness/bin/guard                     →  deny   («.harness/**»)
      Write  repo-hijo/.harness/bin/guard           →  ALLOW

  Ahora todas llevan `**/`, que cubre la raíz Y cualquier profundidad. No son patrones nuevos:
  es el alcance corregido de los que ya había. El dueño de ese espacio había parcheado la norma
  base a mano para tapar el agujero — que un espacio tenga que hacerlo significa que el agujero
  era de la norma base.
- **La excepción no acompañaba a la protección, y no se podía arreglar desde el espacio.**
  `protected_paths` ACUMULA y `writable_paths` REDUCE: cada protección que cubra más profundidad
  que su excepción produce una denegación colateral **irreparable**, porque añadir la excepción
  levanta `HerenciaIrresoluble` y un guardián que no carga deniega todo. Medido: los repositorios
  hijos quedaban sin memoria de agente. `DEFAULT_WRITABLE` pasa a `**/.harness/memory/**`, y las
  dos listas se mueven juntas por contrato (`tests/unit/test_policy.py`).
- **`REDUCE` comparaba cadenas, no cobertura** (`core/refinement.py`). Corregir la norma base
  dejaba ungobernable **todo espacio ya instalado**, porque el instalador escribía el valor
  anterior y pasaba a leerse como «el hijo añade una entrada que el padre no tiene». Ahora la
  inclusión se demuestra (`_cubre`): `X ⊂ **/X` es estrechar, y la dirección contraria sigue
  siendo violación. Ante la duda se responde «no cubre», que es el lado seguro. El efectivo pasa
  de la intersección a la lista del hijo — para toda política que ya cumplía, el mismo resultado.
- **El guardián rechazaba la prosa que MENCIONA una orden denegada.** `_segmentos` extraía
  órdenes de `$(…)` y de acentos invertidos sobre el cuerpo de un documento aquí, que el shell
  **no expande**. Un agente que documentaba en markdown la frontera de lo que NO había ejecutado
  se bloqueaba a sí mismo:

      cat > 00_AUTHORIZATION.md <<'EOF'
      `adb root`, fastboot, flashing, `dd`, escritura de particiones…
      EOF
                                  →  deny  («dd:*»)

  Medido también con `` `sudo` `` y con `` `rm -rf /` ``, que además salía como
  «fuera-del-espacio» porque `core.effects` leía el `/` del texto como destino real. Ya le había
  pasado a `_partir` con las comillas —lo cuenta su docstring— y se arregló sólo para comillas.
  Ahora `_sin_cuerpos_citados` descarta el cuerpo de `<<'EOF'` y `<<"EOF"`; `<<EOF` sin citar SÍ
  expande y se sigue analizando, y la línea del operador se conserva siempre, así que la
  redirección se sigue juzgando. Un control que salta con el TEXTO y no con la ACCIÓN se rodea:
  el rodeo medido fue dejar de usar el shell para escribir, y entonces el canal deja de mirarse.
- **Una política mínima legítima no cargaba.** `{"schema": "harness.policy/v1", "name": "x",
  "version": "1"}` —la forma natural de decir «acepto la norma base»— levantaba
  `PoliticaIlegible` hablando de «la política de OTRO programa» y enumerando cero campos ajenos,
  y el guardián denegaba todo. Incoherente con `{}`, que sí valía. Ahora un documento que declara
  NUESTRO esquema y ninguna clave ajena es una política mínima; con una sola clave ajena presente
  el control sigue cazando el caso real que lo motivó (nueve secciones de otro contrato).
- **Denegar sin nombrar la alternativa desvía en vez de proteger.** El mensaje único acusaba de
  «mover la puerta» también al agente que CREA un fichero nuevo dentro de un nombre reservado.
  Caso medido: un espacio cuyo entregable era un dossier llamado `evidence/` —la palabra que
  refuto reserva para el diario que lo juzga, contrato opuesto— se llevó 9,2 GB y 197 ficheros a
  `/tmp`, fuera de git y en un directorio que el sistema borra a los 3 días. Nunca intentó
  escribir dentro del espacio: no hubo denegación que lo empujara, sólo un nombre reservado y
  ninguna indicación de que renombrar era la salida. Ahora se distingue editar el juez de
  colisionar con su nombre, y el segundo mensaje dice qué hacer.

**Corregido**

- **La herencia no llegaba al guardián.** `refuto policy refine` resolvía `extends`;
  `Policy.load()` —lo que ejecuta el guardián— llamaba a `from_dict()` y no. Medido contra el
  guardián real: un proyecto que heredaba una orden denegada por su cliente obtenía
  `permissionDecision: "allow"`. La etiqueta «IMPLEMENTADO» en el documento de arquitectura era
  el defecto: cerraba el gate con documentación.
- **`ACUMULA` exigía repetición y detectaba mal.** La primera versión obligaba al hijo a repetir
  cada entrada del padre so pena de «retirarla» — justo la repetición que la herencia existe
  para eliminar. Con la unión **no hay sintaxis para retirar**: no se puede violar lo que no se
  puede decir, y eso es más fuerte que detectarlo.
- **`default_modes` estaba clasificado `PROPIO`** («no es seguridad sino interacción»). Falsado
  midiendo: `adapters/claude.py` lo compila a `permissions.defaultMode`, así que un hijo podía
  pasar de `ask` a `bypassPermissions`. Reclasificado a `MODO`. **No** está comprobado que
  `bypassPermissions` anule el gancho `PreToolUse`: eso es comportamiento de Claude Code y aquí
  está `NOT_RUN`.
- **`ENDURECE` se burlaba por omisión.** El padre no escribía `block_secret_content` (de fábrica
  `true`) y el hijo lo ponía a `false`: la cadena resolvía **sin violación** y la detección de
  secretos quedaba apagada. El refinamiento comparaba documentos crudos en vez de lo que el
  padre **aplica**.
- **`init --extends` resolvía la ruta relativa contra el directorio actual** y la guardaba
  relativa al directorio del hijo. Con `--workspace` —la forma de dar de alta un espacio ajeno,
  donde el directorio actual ni pertenece al árbol— la forma relativa fallaba siempre y sólo
  servía la absoluta, justo la que no sobrevive a mover ni clonar el árbol. Falló cerrado, pero
  su mensaje mandaba a materializar la capa base, que no era el problema. Medido el 2026-09-23.
- **La huella de ejecución era ciega al padre.** `core/run.py::fingerprint` digería sólo el
  fichero del hijo: el cliente podía cambiar entero y `compare_fingerprint` decía que el entorno
  seguía igual. **La reanudación afirmaba reproducibilidad sobre una política distinta.**
- **La identidad vivía en estado mutable de módulo.** Con dos espacios resueltos en el mismo
  proceso —lo que hace `refuto verify`— la segunda pisaba a la primera, y un evento podía citar
  la política de otro espacio.
- **La sonda medía bytecode rancio.** Python invalida un `.pyc` por `(mtime, tamaño)`; dos
  mutaciones del mismo tamaño en el mismo segundo servían el bytecode de la anterior, así que una
  mutación podía atribuirse a otra. Aislado con `PYTHONPYCACHEPREFIX`. Y un `finally` no corre
  tras un `SIGKILL`: ahora hay diario en disco con reparación al arrancar, que se disparó sobre
  un huérfano real.
- **El corredor ignoraba el tercer cubo.** `bad = failures + errors` omitía
  `unexpectedSuccesses`, que `wasSuccessful()` sí consulta: el día que se arreglaba un defecto
  marcado `@expectedFailure`, la corrida salía verde y esa prueba dejaba de comprobar nada.
- **`G-SECURITY` atribuía al espacio los hallazgos del repositorio padre** (`gitleaks detect`
  recorre el historial y asciende), **la captura del código de salida en CI nunca ocurría**
  (`set -uo pipefail` no desactiva `-e`) y **el control de cadena de suministro fallaba por un
  falso positivo suyo**.

**Medido** — `python3 refuto.py selftest` → **580/580, 1 omitida** (sólo Windows), 268 s.
2026-09-23, macOS arm64 (Darwin 25.4.0), Python 3.14.6. Eran 478 en `0.3.0`. Reparto: unit 409 ·
contract 26 · selftest 72 · adversarial 73, contado con `ast` sobre métodos de clase —
`grep -rc "def test_"` da 581 porque recoge uno que vive dentro de una cadena.
`scripts/check_stdlib_only.py`, `check_schemas.py`, `check_wiring.py` y `check_citas.py`
(30 citas) salen con `0`.

**Conocido, declarado y no cerrado**

- **`policy wire --repos` colapsa la tercera capa.** El guardián instalado fija `--workspace` al
  espacio que lo aloja y `core/guard.py` no asciende, así que el `policy.json` de un repositorio
  no se lee jamás. Correcto para dos capas; para tres falta que el guardián ascienda desde el
  directorio real. `FAIL`, medido el 2026-09-23.
- **No hay norma en disco.** La capa 1 vive como constantes en `core/policy.py`; mientras no
  exista `policies/base.json`, la cima de toda cadena real es el cliente y **nadie vigila lo que
  la cima retira**.
- **`extends` no comprueba dónde vive el padre.** Una ruta absoluta o un enlace simbólico
  resuelven a cualquier sitio del disco. Explotarlo exige escribir el `policy.json` del hijo, que
  está protegido: es defensa en profundidad, no una escalada. Declarado en
  `tests/adversarial/test_violaciones_refinamiento.py`, con una prueba que fija el comportamiento
  actual para que cerrarlo obligue a decidirlo a conciencia.
- Herencia de **manifiesto**, resolución del padre **por nombre** contra el censo, y segunda
  máquina: `NOT_RUN`. Cuatro puertas devuelven `BLOCKED` para ámbito vacío y `G-SDD` devuelve
  `BLOCKED` donde el contrato dice `NOT_EXECUTABLE`; viven en `gates/**`, protegido, así que
  están escritos como propuesta y esperan a una persona.

## 0.3.0 — 2026-09-22 · primera versión publicable, ahora `refuto`

Esta versión **no añade capacidad**: la separa de la máquina y del historial en que nació.
Todo lo anterior se desarrolló en privado; aquí empieza el historial público.

**Cambiado**

- **El producto se llama `refuto`.** El punto de entrada es `refuto.py` y el envoltorio
  `bin/refuto`. **No** cambian el directorio `.harness/` de cada espacio, las variables
  `HARNESS_*` ni los esquemas `harness.*/v1`: son formato de datos compartido con espacios ya
  instalados, y renombrarlos rompería sin mejorar nada.
- **Sexto runtime: Google Antigravity.** Dialecto propio del guardián (`core/antigravity.py`,
  contrato leído de la documentación embebida en su binario 2.15.1), cableado en
  `.agents/hooks.json` y el informe de sesión inyectado por `PreInvocation`, que es su
  equivalente del prompt de sistema. Motivo: el 2026-09-21 un agente de otro proveedor trabajó
  en un espacio gobernado sin ningún control, y no por carencia del producto, sino porque el
  cableado sólo cubría Claude Code y Kiro.

**Corregido — aprobados vacuos del propio motor** (cada uno con la prueba que falla antes)

- Una suite que ejecutaba **0 pruebas** salía con 0.
- `G-MCP` sin servidores devolvía `PASS`; ahora `NOT_APPLICABLE`, que no aprueba.
- `chat` abría sin guardián en 3 de 4 runtimes mientras la documentación afirmaba lo contrario;
  ahora bloquea, con excepción declarable.
- Los errores de uso de argparse salían con 2 y se confundían con «bloqueado»; ahora 64.
- Quinto estado `NOT_APPLICABLE` en el tipo `Result`, y **exige motivo**.

**Corregido — lo que ataba el producto a una máquina y a unos clientes**

- El aviso de sesión con privilegios mandaba reabrir con un lanzador privado inexistente fuera
  de la máquina del autor; ahora usa `HARNESS_SESSION`, que exporta el propio `refuto chat`.
- La puerta `G-SDD` ejecutaba un núcleo privado con sólo encontrar un fichero con ese nombre;
  ahora es una integración **declarada** y, sin declaración, `NOT_APPLICABLE` sin ejecutar nada.
- La búsqueda de especificaciones estaba escrita para la estructura de un espacio concreto;
  ahora es declarable, con esa convención como uno de los valores por omisión.
- El `.gitignore` que el producto genera ignoraba 2 rutas de estado local y ahora ignora 7. Por
  ese hueco llegaron a versionarse notas internas sobre un cliente en este mismo repositorio.

**Cerrado — deuda que se arrastraba como propuesta**

- Las 6 llamadas de `gates/**` que decodificaban con la codificación del sistema pasan por
  `core/proc.py`. Vivían en un parche (`docs/remediation/gates-portabilidad.patch`) porque en el
  espacio del autor `gates/**` está protegido y un agente no edita al juez que lo evalúa. El
  parche se retiró: al cambiar esos ficheros por otras razones, **había dejado de aplicar**, y un
  parche que no aplica es una promesa rota, no una deuda declarada.

**Añadido**

- `LICENSE` (Apache-2.0, texto canónico), `NOTICE`, `CODE_OF_CONDUCT.md`, `AI-DISCLOSURE.md`,
  `AGENTS.md` como fuente única de reglas para cualquier agente, `INSTALL.md`,
  `docs/estado-del-proyecto.md` y `pyproject.toml` sin dependencias.
- `experimental/`: diseño probado y **no conectado**, declarado como tal y verificado por
  `scripts/check_wiring.py`, que falla si algo vive ahí sin constar en su README.

**Medido** — `python3 refuto.py selftest` → **478/478, 1 omitida** (sólo Windows), 274 s,
2026-09-22, macOS arm64 (Darwin 25.4.0), Python 3.14.6. Reparto: unit 366 · contract 19 ·
selftest 66 · adversarial 27. `NOT_RUN`: Windows, Linux y Python 3.10.

### Incluido en 0.3.0 — el arranque dice lo que hace

**Corregido** (`core/session.py`; aplica a todo espacio que abra `refuto chat`)

- **El arranque se contradecía sobre el proveedor.** El aviso «esta sesión NO usará su
  suscripción» se emitía antes de decidir la limpieza y nunca se retractaba: con
  `--provider clean` salía junto a la línea verde que decía lo contrario. Ahora sólo se avisa si
  la redirección llega de verdad a la sesión. Lo mismo con una redirección **rota**
  (`ANTHROPIC_BASE_URL` sin esquema): el aviso «muere en el primer mensaje» salía aunque `auto` o
  `clean` la fueran a limpiar; ahora dice que está rota y que esta sesión la ignora.
- **Todas las sesiones se llamaban igual.** Con dos abiertas, el agente renombraba al azar. El
  nombre lleva ahora el espacio —`mi-espacio · sesión`, `mi-espacio · solution-architect`— y, con
  tarea, tres piezas: `mi-espacio · PROJ-12 · backend-engineer`.
- **Los árboles de trabajo contaban como especificaciones.** `*` de pathlib casa directorios
  ocultos y `*/*/` alcanzaba `.worktrees/<rama>/…`, así que un espacio con copias de trabajo
  anunciaba varias veces la misma especificación bajo nombres distintos. Siguen siendo candidatas
  cuando se pide una con `--spec`, porque una rama puede divergir y la guarda de ambigüedad debe
  verla.
- **`.harness/state/` entraba en git.** Las dos rutas de instalación escribían `.gitignore`
  distintos y ninguna corregía uno existente. `ensure_gitignore()` es la única vía, y abrir sesión
  la aplica: los espacios ya instalados convergen sin reinstalar. **Límite:** sólo corrige
  `.gitignore`; un `state/` ya versionado sigue versionado hasta
  `git rm -r --cached .harness/state`. **Límite mayor, abierto:** `ensure_gitignore` cubre
  `evidence/` y `state/` y **no** cubre `context/`, `memory/`, `backup/`, `bin/` ni
  `binding.json`, que quedan versionables por defecto.

**Añadido**

- **Aviso de sesiones concurrentes.** Si otra sesión gobernada está abierta sobre el mismo espacio
  (medido en la tabla de procesos, no en el diario), se dice con su pid: dos sesiones comparten
  árbol y lo que una mida la otra puede invalidarlo. La ruta se ancla al inicio de un argumento, y
  se excluye toda la ascendencia del proceso, no sólo el padre. Comprobado en macOS; en Linux,
  `NOT_RUN`.
- 10 pruebas de regresión, de las cuales 4 salen de intentar falsar las otras 6 y fallaban con el
  código previo.

**Estado de la suite en este punto** (`python3 refuto.py selftest`, 2026-09-22, macOS arm64
Darwin 25.4.0, Python 3.14.6 y 3.12): **478/478, 1 omitida** — la omitida sólo corre en Windows.
Reparto por suite (`grep -rc "def test_" tests/<suite>`): unit 366 · contract 19 · selftest 66 ·
adversarial 27.

### Incluido en 0.3.0 — portabilidad

`refuto` corría en macOS y en Linux. En Windows no fallaba a medias: **fallaba en la dirección
peligrosa**, dejando el espacio inoperante con un rastro de auditoría vacío.

**Lo que se midió, y dónde:** sobre la rama aislada de portabilidad, la suite pasó de **258/299**
a **326/326** en Windows. Al integrarla se ejecutó **en macOS**: las 27 pruebas de portabilidad
entran en el total. **En Linux y en Windows este árbol no se ha ejecutado nunca** (`NOT_RUN`): los
326/326 son de aquella rama, no de esto.

**Corregido**

- **`os.geteuid()` en el registro de cada decisión del guardián.** No existe en Windows: la
  excepción caía en el aviso de «auditoría interrumpida» y, como ese aviso hace salir con `2`,
  **toda** escritura quedaba bloqueada — también las que debían permitirse. El diario nunca
  llegaba a escribirse.
- **`os.killpg` y `signal.SIGKILL` al terminar la sonda.** Todo agente se declaraba
  `NOT_INSTALLED` con un `AttributeError` de por medio: un agente perfectamente instalado dado por
  ausente. Ahora el grupo se crea y se mata en el vocabulario de cada sistema
  (`setsid`/`killpg` · `CREATE_NEW_PROCESS_GROUP`/`taskkill /T`).
- **`subprocess(text=True)` decodificaba con la codificación del sistema.** En Windows, `cp1252`:
  la primera tilde de un mensaje del propio programa derribaba a quien lo leía. `G-POLICY` se caía
  leyendo el `stderr` del guardián, donde pone «AUDITORÍA».
- **`print()` de `✓`, `✗` y `⚠` sobre una consola `cp1252`.** `doctor` devolvía un `Traceback` en
  vez de un veredicto, y la respuesta estructurada del gancho moría antes de emitir el JSON.
- **El lanzador sólo existía como guion de `sh`,** y el gancho usaba `VAR=x orden`, que `cmd.exe`
  no ejecuta. Ahora se instalan los dos —`guard` y `guard.cmd`, con CRLF— y el gancho usa la
  sintaxis que ese sistema sabe ejecutar.
- **Los archivos generados heredaban el salto de línea del sistema.** Todo este proyecto compara
  por huella: un CRLF de más convertía «idéntico» en «deriva» y hacía fallar una puerta que no
  tenía nada que reprochar. Lo generado se escribe en LF; `guard.cmd` es la única excepción.
- **`core/trace.py` comparaba rutas con separadores nativos.** Con `tests\fixtures` no casaban las
  exclusiones, el juez indexaba sus propias fixtures y declaraba fantasmas los identificadores que
  ellas inventan a propósito: un `FAIL` en un proyecto impecable.
- **`scripts/check_wiring.py` declaraba desconectado el árbol entero** —81 falsos positivos— por la
  misma razón. Un verificador que grita tanto se aprende a ignorar.

**Añadido**

- `core/proc.py`: el único sitio del árbol que puede nombrar una primitiva POSIX. Donde el
  concepto no existe devuelve «no aplica» en vez de inventar un `0` que significaría «soy root».
- `tests/unit/test_portabilidad.py`: entre otras, un barrido que **falla si alguien vuelve a
  escribir `text=True` u `os.geteuid()` fuera de `core/proc.py`**.
- `.gitattributes`: el repositorio deja de depender del `core.autocrlf` de quien clona. Todo en
  LF, salvo `*.cmd` y `*.bat`, que exigen CRLF.
- **`bin/refuto` y `bin/refuto.cmd`: el comando que la documentación llevaba prometiendo.** La
  documentación escribía `refuto verify` y ese ejecutable no existía: la primera orden del manual
  respondía `command not found`. Los dos lanzadores se resuelven por su propia ubicación, así que
  funcionan invocados desde el espacio gobernado, que es donde se usan. Y llegó con modo `100644`,
  así que `./bin/refuto` respondía `permission denied`: lleva ahora el bit de ejecución, y dos
  pruebas lo comprueban.

**Retirado**

- **`docs/manual/`** entero: generaba un `.docx` con la marca personal del autor en los metadatos,
  sus capturas eran de un repositorio privado de cliente, y rehacer las figuras exigía un navegador
  externo —fuera de la regla de «sólo biblioteca estándar»—. Con él desaparece el `import docx`
  que hacía fallar `scripts/check_stdlib_only.py`: comprobado el 2026-09-22, ese guion devuelve
  ahora `✓ sólo biblioteca estándar`, `rc=0`.

## 0.2.2 — *sin publicar* · el agente sabe contra qué entorno trabaja

**No hay commit ni etiqueta de esta versión.** Lo que sigue describe el trabajo, no una entrega.

**Añadido**

- **`core/environments.py`** y `refuto environments|entornos show|check` — el espacio declara sus
  entornos en `.harness/environments.json`, y el informe de sesión abre diciendo **cuál es el de
  trabajo**, con sus dominios, máquinas, servicios, plano de datos, cómo se llega y qué trampas
  tiene. Va antes que el inventario de código: es el marco con el que se lee cualquier sondeo
  posterior.
- **Se declara, no se descubre.** Un descubridor que elija «los dominios de este proyecto» por
  heurística puede apuntar a producción creyendo que es desarrollo. El archivo está bajo
  `.harness/`, protegido: lo escribe una persona; el agente sólo lo lee. Un agente que puede
  reapuntarse solo a otro entorno puede reapuntarse a producción.
- **`check` vuelve a sondear** y compara con lo declarado, porque una declaración con una fecha
  dentro se pudre en silencio. Con `--write` actualiza el sondeo y la fecha.
- **Tabla de cómo se lee un sondeo** en el informe. `401` y `403` significan **vivo y exigiendo
  credenciales**; sólo `503`, `521` y «sin DNS» son una caída.

**Corregido**

- **El sondeo medía la protección de bots, no el servicio.** `urllib` sin `User-Agent` propio
  recibe **403 de un CDN en todo**, y el primer `check` devolvió 403 en todos los dominios de un
  espacio —frontend vivo y servicio caído por igual—. Detectado en el acto porque `curl` daba 200
  sobre el mismo dominio, en la misma máquina y el mismo segundo. Se manda un `User-Agent`, y
  `verificar()` **avisa cuando todos los dominios coinciden**: un instrumento que puede fallar
  entero tiene que decirlo antes de que alguien firme el resultado.

**Por qué existe esta versión.** Una sesión concluyó que «nada de esta plataforma está sirviendo»
tras sondear los dominios de **producción** dando por hecho que eran los del entorno de trabajo.
Desarrollo usaba otra familia entera de nombres, y **la lista correcta estaba publicada** en la
cabecera `content-security-policy` que sirve la propia aplicación. No se perdió una sonda: se
firmó un diagnóstico de plataforma completo sobre el entorno equivocado.

## 0.2.1 — *sin publicar* · el informe habla del proyecto, y la memoria vuelve

Revisión del arranque de sesión y de los guardas, medida sobre el diario de decisiones de un
espacio real y privado (`policy/decision`, ~14 900 decisiones en una semana). Las cifras que
siguen son de **ese corpus**: describen lo que se encontró, no una propiedad del producto.

**Añadido**

- **`core/knowledge.py`** — qué ES el espacio, no sólo qué está prohibido en él. Inventaría
  componentes y tecnología del sistema de archivos, lee el registro de capacidades si el espacio
  mantiene uno, y separa siempre lo **medido** de lo **declarado**. Detecta el `.git` como
  fichero, así que ve los árboles de trabajo, que ninguna medición anterior contaba.
- **Recuperación de memoria en el informe** (`_memoria`). `core.memory` sabía guardar notas desde
  0.2.0 y **nada las traía de vuelta**: una nota que nadie recupera es un fichero, no una memoria.
- **`Policy.writable_paths`** — excepciones evaluadas ANTES de lo protegido. `.harness/**`
  protegía la evidencia y arrastraba la memoria, cuyo contrato es el contrario. En el corpus
  medido, `.harness/memory/` **no existía** tras una semana de uso, porque toda escritura que lo
  habría creado se rechazaba.
- **`Policy.external_write_allow`** — las únicas raíces escribibles fuera del espacio, declaradas
  una a una: la memoria del propio agente y su cuaderno de sesión. Todo lo demás fuera del árbol
  sigue siendo travesía de directorios.
- **`digest.classify`** — separa **prueba** (la cadena tiene forma de credencial emitida) de
  **indicio** (algo llamado `secret` recibe un valor). La prueba rechaza; el indicio lo decide una
  persona.

**Corregido**

- **El informe ya no recorta en silencio.** `protected_paths[:12]` y `command_deny[:6]` escondían
  al agente la mitad de las reglas que debía respetar. En el corpus medido, los rechazos caían
  sobre reglas que el agente **no podía ver** tanto como sobre las visibles: la mitad de los
  choques los causaba el recorte.
- **El detector de secretos ya no castiga al código que hace lo correcto.** La regla anterior
  rechazaba cualquier coincidencia, y producía bloqueos sobre módulos de backend perfectamente
  sanos: `let secret = std::env::var("JWT_SECRET")?`, `secret: process.env.JWT_SECRET` y
  `password: ${VAULT_PASSWORD}` son las formas **buenas** de no tener el secreto en el árbol.
  Ninguno de los secretos reales del diario lo detectó esa regla: los cazaron los patrones de
  forma.
- **`_matches_command` ya no corta a media palabra.** `dd:*` rechazaba `ddev` y `ddgr`. La frontera
  distingue ahora nombre de programa (`mkfs` → `mkfs.ext4` sí, `dd` → `ddev` no) de bandera corta
  (`rm -rf` → `rm -rfv` sí, porque las banderas se agrupan).

**Cambio de contrato**

- Un literal sospechoso sin forma de credencial pasa de `deny` a **`ask`**. No es una vía de
  escape: en un runtime sin respuesta estructurada el guardián sigue saliendo con 2 y la escritura
  no ocurre. La invariante que se sostiene es «ningún secreto entra al árbol **sin que alguien lo
  decida**», que es la que importaba; «todo termina en `deny`» no lo era.
  `tests/adversarial/test_attacks.py` lo comprueba con `≠ ALLOW` además de con el estado exacto.

## 0.2.0 — 2026-08-27 · plataforma operativa

De «algo que verifica» a un sistema que descubre, decide, conduce y demuestra.

**Añadido**

- **Descubrimiento** (`refuto discover`) del entorno, el origen y el repositorio, con confianza
  declarada y umbrales fijos. Una carpeta con el nombre adecuado no es un origen: un origen es algo
  con manifiesto válido cuyas huellas coinciden con sus archivos.
- **Vínculo** (`refuto bind`): la ambigüedad se pregunta una vez y se escribe, anclada al
  **commit**, no a la ruta.
- **Grafo de capacidades** con siete estados. `BLOCKED` describe lo que está instalado y no sirve
  — que no es `MISSING` ni `INSTALLED` a secas.
- **Cálculo de herramientas** por stack y por fase: `REQUIRED` · `RECOMMENDED` · `OPTIONAL` ·
  `NOT_APPLICABLE`. Propone instalación oficial; **nunca instala**, y nunca propone `curl | sh`.
- **22 roles de ingeniería** con contrato (`roles/registry.json`), en 9 grupos.
- **Enrutado por capacidad** (`core/routing.py`): se elige runtime por lo que sabe hacer, y entre
  los que cumplen gana el que deja **menos restricciones sin aplicar**. Toda decisión explica por
  qué eligió y por qué descartó.
- **Contexto de ejecución** (`refuto context`): 10 archivos + `context-report.md`, con una sección
  de *lo que no se sabe*.
- **Memoria en cinco capas** (`refuto memory`), separada de la evidencia.
- **Ciclo de vida de 13 fases** con criterio de entrada y de salida.
- **Motor de ejecución** (`refuto plan|run|resume|status`), en seco salvo `--execute`, con guardia
  de reanudación que compara la huella del entorno.
- **Cinco puertas nuevas**: `G-TRACE`, `G-SECURITY`, `G-PR`, `G-HUMAN`, `G-ROLES`. Total: trece.
- **Revisión humana como artefacto**: quien revisa no puede ser quien generó.

**Corregido**

- `Result` **rechaza construirse** como `PASS` con hallazgos. Hace imposible en las trece puertas a
  la vez el defecto que tenía `G-HUMAN`.
- El router prefería el runtime donde la política **no** se aplica; ahora la aplicabilidad manda.
- El fallback reelegía al agente que acababa de fallar.
- El descubrimiento tardaba 96 s sobre 244 repositorios; ahora 0,8 s, en dos fases. (Medido una
  sola vez, en macOS arm64, el 2026-08-27; no se repitió.)
- Acotar la puntuación antes de ordenar empataba 251 candidatos en 1.00.
- El tracer indexaba las fixtures del propio verificador.
- La raíz de búsqueda por defecto era sólo el directorio actual, y el origen puede vivir **al
  lado** del repositorio.
- `G-PR` contaba sólo lo confirmado y decía «0 archivos cambiados».
- `G-HUMAN` exigía las cinco revisiones del ciclo tras ejecutar una sola fase.

## 0.1.0 — 2026-08-27 · remediación

- Escalera de ejecutabilidad de cinco peldaños (`H-01`).
- Integridad referencial de MCP con `server/discover` y caída a `initialize` (`H-02`).
- Política canónica, un guardián y enganche en la ruta del CLI (`H-03`).
- Lock anclado por commit inmutable, verificado antes de escribirse (`H-06`).
- Puerta de deriva de la flota (`H-07`) y contrato de skills (`H-08`).
- Ocho puertas, cuatro estados, evidencia con procedencia.
- 112 pruebas en cuatro suites, medidas ese día.
