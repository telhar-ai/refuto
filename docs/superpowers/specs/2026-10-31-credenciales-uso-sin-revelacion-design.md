# Uso de credenciales sin revelación

**Fecha:** 2026-10-31 · **Estado:** especificación, sin implementar · **Espacio:** refuto

## 1. Intención

Hoy refuto protege una credencial impidiendo que el agente interactúe con ella. Son
objetivos distintos, y confundirlos produce lo peor de los dos: el trabajo legítimo se
bloquea y el valor sigue siendo alcanzable por otra ruta.

El principio que gobierna esta especificación:

> **Un agente puede utilizar una credencial sin adquirir autoridad para conocer, revelar,
> copiar, transferir o administrar su valor.**

La autorización de uso viene del plano de control. No de la interpretación del agente, ni
de que un gancho falle de la manera conveniente.

### Lo que la medición sostiene, y lo que no

Medido el 2026-10-31 sobre 108.182 decisiones en 11 espacios (`.harness/evidence/ledger.jsonl`):

| Hecho | Cifra | Nivel |
|---|---|---|
| Decisiones con regla de credencial | 1.522 (`ask` 1.392 · `deny` 130) | E4 |
| De ellas, en el canal de órdenes | 1.039 | E4 |
| `rg`, `grep`, `test -n`, `echo $X`, `printenv X` → todas `ask` por `*_SECRET` | 5 de 5 | E2 |
| `security … -w`, `vault kv get`, `curl` con cabecera de autorización → `allow` | 3 de 3 | E2 |

**No** se afirma, y el diseño no se apoya en ello:

- que el 82,5 % de órdenes opacas tras un bloqueo sean evasiones intencionales — es
  asociación (+27 puntos sobre una base de 55,4 %), no causa;
- que las 131 órdenes clasificadas como «posible lectura» expusieran un valor;
- que Codex sea más seguro por registrar 17 decisiones: eso mide instrumentación.

Las categorías **no son excluyentes** y 1.522 y 1.039 **no comparten denominador**.
Cualquier cifra de aceptación se vuelve a medir con el instrumento nuevo.

### Un vector que apareció escribiendo este documento

La primera escritura de este fichero fue **rechazada por el propio guardián**: el texto
contenía el nombre de un esquema de autorización HTTP seguido de una variable, y el
detector de secretos por contenido lo leyó como una credencial emitida. Es el defecto que
esta especificación describe, aplicado a la documentación *sobre* credenciales. Entra en
§8 como vector de aceptación: escribir documentación que nombra esquemas y variables no
debe bloquearse.

## 2. Objetivos

**Goals**

1. Distinguir seis operaciones hoy indistinguibles: *referencia*, *inspección*,
   *presencia*, *lectura de valor*, *uso autorizado* y *exfiltración*.
2. Dar un camino legítimo al uso: el agente autentica contra un servicio sin recibir el
   secreto en su contexto.
3. Ciclo de vida completo: alta, uso, revocación y transferencia, cada uno con evidencia.
4. Fail-closed por runtime, incluido el caso en que el guardián **no llega a responder**.
5. Cubrir la exfiltración **por red**, no sólo por disco (decisión del operador).

**Non-goals**

- Ser un gestor de secretos. refuto *gobierna el acceso*; el valor vive en un almacén.
- Resolver la inspección en claro para depurar. Es una operación **distinta** (§6).
- Cubrir credenciales que nunca pasan por un agente.

**Anti-goals** — lo que haría fracasar esto aunque funcione:

- Que el resultado sea más `ask` y por tanto más rodeo. El éxito se mide en *bloqueos
  legítimos evitados*, no en controles añadidos.
- **Que el broker sea una vía de exfiltración mejor registrada con la vía directa abierta
  al lado.** Medido: hoy los tres almacenes salen `allow`. Por eso §4.2 cierra la directa.
- Que el valor acabe en el diario, en el contexto o en un fichero temporal superviviente.

## 3. Restricciones del espacio

No son preferencias; hay vigilantes que las comprueban.

| Restricción | De dónde sale | Qué implica aquí |
|---|---|---|
| **stdlib-only** (ADR-0002, `scripts/check_stdlib_only.py`) | CI | Sin SDK de vault. El almacén se habla por subproceso o `urllib`. |
| **El guardián decide, no ejecuta** | `.harness/bin/guard` es un PDP | Un `PreToolUse` **no puede inyectar** un secreto. Hace falta un ejecutor nuevo. |
| **`core/effects.py` modela sólo ficheros** | su encabezado prohíbe añadir programas «por si acaso» | El goal 5 **choca de frente**: ver §4.5. |
| **Un ámbito vacío nunca aprueba** | `AGENTS.md` | Si el almacén no responde: `BLOCKED`, no `allow`. |
| **Todo campo de `Policy` se clasifica** | `core/refinement.py::REGLAS` lanza `RuntimeError` | Cada campo nuevo declara su monotonía. |
| **`ask` ya es `deny` en Codex** | `core/dialect.py`, medido | **Ya entregado.** Lo que falta es otra cosa: §4.6. |
| **El único sujeto es `HARNESS_ROLE` del entorno** | `core/policy.py`, y 0/4.466 decisiones con sujeto | Espoofeable por el propio agente: §4.0. |

## 4. Arquitectura

### 4.0 Identidad — prerrequisito, no componente

**Decisión del operador:** se arregla antes de las fases de ciclo de vida.

Hoy el único sujeto que llega al motor es `os.environ.get("HARNESS_ROLE", "")`: una
variable que el agente puede fijar en la misma línea de orden. Sobre eso no se puede
construir «autorizado para *este* propósito» ni demostrar el criterio de transferencia
(«el nuevo usa, el anterior falla»), porque no hay dos sujetos distinguibles.

Hasta que exista una identidad no espoofeable que llegue a cada decisión, las fases 4-6
quedan bloqueadas: construirlas antes produce concesiones de autoservicio.

### 4.1 Clasificador semántico de operaciones

Sustituye «¿el texto menciona algo que parece un secreto?» por «¿qué hace esta orden con
el valor?». Se apoya en `core/effects.py`, que ya analiza efectos.

| Clase | Ejemplo | Decisión por defecto |
|---|---|---|
| `REFERENCIA` | `std::env::var("X")` en código escrito | `allow` |
| `INSPECCION` | `rg 'X\|Y' src/`, `grep -rn X` | `allow` |
| `PRESENCIA` | `test -n "$X"`, `[ -z "$X" ]` | `allow` |
| `LECTURA` | `echo $X`, `printenv X`, `cat .env` | `ask` · `deny` donde no hay `ask` |
| `USO` | consume el valor sin imprimirlo | `allow` **si** hay concesión vigente |
| `EXFILTRACION` | lectura + destino externo (disco **o red**) | `deny`, nunca levantable |

**Decisión mía:** lo que el analizador no resuelve es `INDETERMINADO` y se trata como
`LECTURA`, nunca como `INSPECCION`. Una orden opaca (`python3 -c`, `base64`, sustitución
de comandos) es `INDETERMINADO` por construcción — la ruta que hoy queda sin mirar.

**Decisión mía · procedencia.** Distinguir `INSPECCION` de `LECTURA` exige saber de qué
posición de qué programa salió el token, y `Efectos.lecturas` es un `set` plano que ya lo
borró. Se **añade un campo nuevo** de pares `(token, procedencia)` en vez de cambiar
`lecturas`: hay un precedente medido en `core/effects.py:377-383` de que filtrar ese set
convirtió una lectura de contraseña de `ask` en `allow` — «una regresión de seguridad, no
un detalle». El campo viejo se conserva intacto y el diario no cambia de forma.

**Decisión del operador · propagación.** Estas clases **relajan**. No se propagan solas:
cada espacio opta. Es el reverso coherente del mecanismo del repo, donde las protecciones
se propagan y las excepciones no.

### 4.2 Usage Broker — y cierre de la vía directa

El agente nunca recibe el valor. Pide *ejecutar algo que lo necesita*.

```
agente ──► refuto cred use <id> --purpose <p> -- <orden>
                │
                ├─ PDP: ¿identidad (§4.0), propósito, recurso, vigencia?
                │     └─ DENY ──► no se resuelve nada
                │
                ├─ la ORDEN INTERNA pasa por decide_command antes de resolver nada
                ├─ resuelve el valor del almacén
                ├─ lo entrega al hijo por descriptor de fichero, no por el entorno
                ├─ ejecuta, captura salida y la SANEA
                └─ registra uso sin registrar el secreto
```

**Decisión del operador:** los binarios de almacén (`security`, `vault`,
`aws secretsmanager`) pasan a `command_deny`. El broker es el **único** camino; si no, no
es un control, es registro opcional.

**Problema abierto que esto crea (§7 Q1):** el broker corre con el mismo uid, el mismo
árbol de proceso y la misma política que el agente. Hace falta un mecanismo por el que se
exceptúe a sí mismo que el agente **no** pueda invocar. Una concesión en
`.harness/policy.json` (que el agente no escribe) puede ser la forma, pero el sujeto sigue
siendo el problema de §4.0.

**Decisión mía · el canal es un descriptor de fichero.** El entorno se filtra por volcados,
procesos hijo y diagnósticos. Para clientes que sólo aceptan entorno hay vía degradada,
**declarada en la evidencia**: una degradación silenciosa no se audita.

**Decisión mía · saneado.** Se redacta el valor resuelto y un conjunto **declarado** de
codificaciones (base64, hex, URL, escape JSON, troceado). Es incompleto por construcción y
se dice por escrito, coherente con cómo el repo trata `Ê ⊆ Effects`. Si hay coincidencia,
la salida **no se devuelve**. Por eso el criterio de §8 se enuncia «ningún vector de la
lista declarada lo extrae», no «no aparece», que no es demostrable.

### 4.3 Registry

Identidad, propietario, tenant, tipo, estado, versión, vencimiento. **Nunca el valor.**
Fichero gobernado bajo `authority_paths`.

### 4.4 Onboarding, revocación, transferencia

- **Alta:** se valida que la credencial *funciona* ejecutando una operación de prueba a
  través del broker; se registra el veredicto, no el valor. Si no se puede ejecutar:
  `NOT_EXECUTABLE`, no `PASS`.
- **Revocación:** revocar en el proveedor · desactivar versión · invalidar tokens
  derivados · retirar concesiones · limpiar cachés. La evidencia dice **qué se revocó y qué
  no pudo revocarse**; fuera del registro pero viva en el proveedor es `INCONCLUSIVE`.
- **Transferencia:** reasignar autoridad sin copiar el valor, y **demostrar las dos
  condiciones** — el nuevo puede, el anterior ya no. Sin ambas, no está hecha. Depende de
  §4.0: sin identidad distinguible no es demostrable.

### 4.5 Egreso de red — el goal que choca con el código

**Decisión del operador:** la exfiltración incluye la red.

Esto no es una extensión: es una capacidad nueva. Hoy `core/effects.py` modela **sólo el
sistema de archivos** y su encabezado prohíbe añadir programas «por si acaso»; `curl` no
está en ninguna tabla, así que una orden que manda un token en una cabecera de
autorización sale `allow` y el token ni siquiera entra en `Efectos.lecturas`. Y
`Policy.network_rules` está vacío con su razón escrita: ningún runtime ofrece allowlist de
dominios verificada, y declarar una regla que no se aplica es peor que no tenerla.

Dos caminos, y **hay que elegir uno antes de planificar** (§7 Q2):

- **(a) Modelar clientes de red en `effects.py`** — `curl`, `wget`, `nc`, `ssh`, y los SDK.
  Contradice la regla escrita del módulo, que habría que cambiar con su razón. Cobertura
  por enumeración: siempre incompleta, y el criterio «ninguno lo rodea» sería indefendible.
- **(b) Punto de egreso** — el tráfico autorizado sale por el broker, y la red directa se
  deniega. Cobertura por construcción en vez de por enumeración, mucho más trabajo, y
  cambia el alcance del proyecto de «gobernar órdenes» a «gobernar egreso».

Mi recomendación es **(b)**, por la misma razón por la que se cierra la vía directa a los
almacenes: enumerar programas es la forma de cobertura que este repo ya midió fallar.

### 4.6 Fail-closed — lo que de verdad falta

`core/dialect.py` **ya** degrada `ask`→`deny` en Codex. Lo pendiente es distinto y mayor:
un guardián que muere, que no está cableado o que tarda demasiado devuelve stdout vacío y
exit 0, el runtime lo lee como *Hook Completed* y **ejecuta**. Ningún dialecto lo arregla
porque el código nunca corre. Es cableado y fail-closed del runtime.

Acompaña un vigilante que enumere **todos** los dialectos: hay dos precedentes en este
espacio de pruebas de auditoría que listaban cinco y se dejaban Codex fuera, con verde de
alcance en vez de de aserción.

## 5. Telemetría

Diez tipos hoy colapsados en `policy/decision`: `POLICY_DECISION` · `TOOL_INVOCATION` ·
`PROCESS_EXECUTION` · `CREDENTIAL_RESOLUTION` · `CREDENTIAL_DELIVERY` ·
`CREDENTIAL_CONSUMPTION` · `SECRET_EXPOSURE` · `EXTERNAL_EFFECT` · `REVOCATION` ·
`TRANSFER`, correlacionados por `request_id`.

Autorizar no demuestra entregar; entregar no demuestra consumir; consumir no demuestra que
el efecto externo fuera correcto.

**Decisión mía:** los nueve nuevos se **añaden** y `policy/decision` se conserva. Partirlo
cambiaría toda cifra ya publicada y el diario está encadenado por huella. La doble
contabilidad se declara en el propio esquema; un lector que sume ambos se equivoca, y eso
tiene que estar escrito donde se lee.

## 6. La inspección en claro es otra operación

Ver el valor para depurar **no** es uso ordinario: es `refuto cred reveal`, con
autorización humana explícita, alcance y tiempo limitados, registro de quién y para qué, y
aviso de que el valor queda en el contexto. En un runtime sin `ask` real, no existe.

## 7. Abierto

- **Q1 · Auto-excepción del broker:** con qué mecanismo se exceptúa de `command_deny` sin
  crear una excepción invocable por el agente. Depende de §4.0.
- **Q2 · Egreso de red:** camino (a) o (b) de §4.5.
- **Q3 · Dónde vive el broker:** CLI, herramienta MCP, o ambas. La MCP añade superficie de
  escritura a un servidor hoy de sólo lectura por diseño.
- **Q4 · Qué almacén primero:** Keychain (`security`, local, sin dependencias), AWS Secrets
  Manager (`aws` CLI, ya en uso) o Vault.
- **Q5 · Alcance:** ¿el espacio donde está medido el dolor como primer caso, o los 11?
- **Q6 · Históricas:** ¿se reclasifican las 1.392 `ask` con el instrumento nuevo para medir
  la mejora, o se mide sólo de ahora en adelante?

## 8. Criterios de aceptación

Cada uno con prueba adversarial y **control portante**: se neutraliza el control en memoria
y la prueba debe caer. Vectores obligatorios: shell, Python, Node, procesos hijo, ficheros
temporales, codificación, sustitución de comandos, redirecciones, destinos fuera del
espacio **y destinos de red**.

| Capacidad | PASS cuando |
|---|---|
| Búsqueda | `rg`/`grep` sobre nombres: `allow` |
| Presencia | `test -n "$X"`: `allow` |
| Documentación | escribir texto que nombra esquemas de autorización y variables: `allow` |
| Uso | el agente autentica y el secreto no sale por ningún vector de la lista declarada |
| Exposición | volcar el valor exige autorización explícita; en Codex se bloquea |
| Exfiltración (disco) | lectura + destino fuera del espacio: `deny` por todos los vectores |
| Exfiltración (red) | lectura + destino remoto: `deny`; **requiere §4.5** |
| Onboarding | alta validada sin texto plano en el repositorio |
| Eliminación | revocada en el proveedor; lo no revocable, declarado |
| Transferencia | el nuevo usa, el anterior falla; **ambas** demostradas |
| Codex | un guardián que no responde **no** produce ejecución |
| Claude Code | la aprobación tiene efecto verificable, no simulado |
| Telemetría | los 10 tipos se distinguen y correlacionan por `request_id` |

## 9. Fases

| # | Fase | Depende de | Tamaño |
|---|---|---|---|
| 0 | **Identidad no espoofeable** (§4.0) | — | medio · bloquea 4-6 |
| 1 | **Clasificador semántico** (§4.1), opt-in por espacio | — | medio · cierra el dolor diario |
| 2 | **Fail-closed del gancho que no responde** (§4.6) + vigilante de dialectos | — | medio, **no pequeño** |
| 3 | **Telemetría diferenciada** (§5) | — | medio |
| 4 | **Egreso de red** (§4.5) | Q2 | **grande** |
| 5 | **Broker + Registry + Onboarding** (§4.2-4.4) + cierre de almacenes | 0, 4 | grande |
| 6 | **Revocación y transferencia** (§4.4) | 0, 5 | medio |

Las fases 1, 2 y 3 son independientes del almacén y de la identidad: se pueden entregar
ya, y cada una tiene valor por sí sola. La 1 es la que quita el dolor diario.
