# Evidencia y memoria de agentes: investigación para ADR-0025

Fecha: 2026-11-20. Tres líneas: (A) frontera externa (papers, estándares, foros), (B) los sistemas propios del ecosistema que usa refuto, medidos sobre código y diarios, (C) lo que dicen los diarios de refuto sobre su propio uso.

Confianza: **VERIFIED** (fuente primaria leída) · **SUPPORTED** (resumen o fuente secundaria) · **ANECDOTAL** (foros) · **UNVERIFIED** (no abierta). Nada de esta página aprueba una decisión de seguridad por sí solo.

## A · Frontera externa

### A.1 Sobre de atestación

| Pieza | Qué aporta | Estado |
|---|---|---|
| in-toto Statement v1 (`spec/v1/statement.md`) | `subject` con digest, `predicateType` URI, `predicate` abierto | VERIFIED |
| DSSE v1.0.2 (`secure-systems-lab/dsse/envelope.md`) | `payloadType` firmado, varias firmas, sin canonicalizar; PAE `DSSEv1 len tipo len cuerpo`; prohibido reparsear tras verificar | VERIFIED |
| in-toto ITE-5 (`spec/v1/envelope.md`) | exige varias firmas: `COSE_Sign` cumple, `COSE_Sign1` no | VERIFIED |
| SLSA Provenance v1 | `builder.id` como identidad del productor; parámetros externos (no confiables) separados de los internos | VERIFIED |
| SCITT, RFC 9943 (junio 2026) | Signed Statement = `COSE_Sign1`; recibos de inclusión; define *equivocation* | VERIFIED (parcial) |
| RFC 9162 (CT 2.0) | log append-only genérico | VERIFIED (resumen) |
| Sigstore / Rekor | log de transparencia público con monitores | SUPPORTED |
| W3C PROV-O | vocabulario de procedencia, sin firma ni transparencia | VERIFIED (parcial) |
| OpenTelemetry GenAI | convenciones movidas a un repositorio propio, «Schema URL: TODO» | SUPPORTED: no fijarlas como contrato |

**Lectura:** el sobre común es in-toto en DSSE. SCITT exigirá un puente explícito a `COSE_Sign1`; no son equivalentes.

### A.2 Memoria de agentes

| Obra | Aporte | Fuente |
|---|---|---|
| Generative Agents (Park et al., 2023) | flujo de experiencias + reflexión + recuperación | arXiv 2304.03442 · VERIFIED |
| MemGPT (Packer et al., 2023) | memoria jerárquica tipo sistema operativo | arXiv 2310.08560 · VERIFIED |
| Zep/Graphiti (Rasmussen et al., 2025) | grafo temporal; cada hecho remonta a su episodio | arXiv 2501.13956 · VERIFIED (resumen); bitemporalidad estricta UNVERIFIED |
| A-MEM (Xu et al., NeurIPS 2025) | notas enlazadas que evolucionan | arXiv 2502.12110 · VERIFIED |
| Mem0 (Chhikara et al., 2025) | extracción y consolidación; cifras autoinformadas | arXiv 2504.19413 · VERIFIED |
| Survey «Memory in the Age of AI Agents» (Hu et al., 2025–26) | formas, funciones y dinámicas; fiabilidad como frontera | arXiv 2512.13564 · VERIFIED |

Las cifras de benchmarks (DMR, LOCOMO, LongMemEval) las publica cada proveedor sobre sí mismo: **no son comparables entre sí**.

### A.3 Ataques a la memoria

| Ataque | Vector | Fuente |
|---|---|---|
| AgentPoison (Chen et al., 2024) | puerta trasera en memoria/RAG, >80 % de éxito con <0,1 % de envenenamiento | arXiv 2407.12784 · VERIFIED (venue UNVERIFIED) |
| MINJA (Dong et al., 2025–26) | inyección de memoria sólo mediante consultas normales | arXiv 2503.03704 · VERIFIED |
| Sleeper memory poisoning (2026) | un documento externo hace guardar una memoria falsa, que se activa más tarde | arXiv 2605.15338 · VERIFIED (cifras autoinformadas) |
| Tool poisoning en MCP (Invariant Labs) | instrucciones ocultas en descripciones de herramientas | VERIFIED; la especificación MCP las declara no confiables |
| OWASP Top 10 for Agentic Applications 2026 | «Memory and Context Poisoning» en la lista | SUPPORTED: no se leyó el PDF oficial |

**Lectura:** todos entran por **contenido**. Firmar prueba origen, no veracidad. La defensa que el puerto puede aplicar es procedencia por entrada, cuarentena por origen y trato como dato.

### A.4 MCP

- Autorización 2025-06-18 (VERIFIED): OAuth 2.1, audiencia ligada con `resource` (RFC 8707), sin *token passthrough*, 403 para scope insuficiente. Para stdio, las credenciales salen del entorno.
- La revisión vigente es 2026-07-28 (VERIFIED que existe). Las diferencias de autorización respecto de 2025-06-18 están UNVERIFIED.
- El servidor de memoria de referencia (`modelcontextprotocol/servers/src/memory`, VERIFIED) no guarda autor, tiempo ni fuente, y borra en cascada: sirve como proveedor de memoria, nunca como evidencia.

### A.5 Foros (ANECDOTAL)

- **Mem0 #5352:** hechos contradictorios sin recencia. El hilo propone `superseded_by`/`valid_to` no destructivos. Invalidar, no borrar.
- **Mem0 #6080:** un despliegue auto-alojado sin autenticación y con `user_id` aportado por el llamante. Lo afirma quien reporta, sin confirmación de los mantenedores.
- **Show HN (varios):** cadenas de huellas con ancla externa. Ninguno usa in-toto ni SCITT. «Tamper-evident ≠ tamper-proof» es el consenso.
- **Reddit:** no se recogió nada. Letta, LangMem y las memorias nativas de los asistentes comerciales: UNVERIFIED.

## B · Sistemas propios (medidos sobre código y documentación; nombres de servicio genéricos)

| Sistema | Qué es | Garantías medidas | Estado |
|---|---|---|---|
| Memoria del producto | sobre CloudEvents; texto cifrado en reposo; `time` del productor y `received_at` del servidor; supersesión que conserva lo reemplazado | aislamiento por inquilino con RLS forzada y el token por encima del cuerpo; **sin cadena ni firma**; olvido lógico con copias residuales (hallazgo alto de su auditoría) | lectura por MCP con scope `…:read`; escritura sin identidad de agente; clasificada EXPERIMENTAL |
| Puente MCP de memoria | herramienta `recall` que devuelve citas con procedencia y avisa «dato, nunca instrucción» | escritura deshabilitada a propósito | 403 `insufficient_scope` con la identidad de persona; la renovación de credenciales es frágil |
| Servicio de custodia de evidencia | Merkle + log de transparencia; verificador offline | capacidad `evidence` vacante; anclaje deshabilitado | no desplegado |
| Decisor de políticas | único productor real de evidencia; firma con clave efímera | «quién firmó» no se puede establecer | activo en desarrollo |
| Servicio de consenso | ordena y certifica checkpoints; refuto ya lo verifica offline (ADR-0017) | 10 de 11 sondas coinciden (refuto rechaza más en la restante) | propuesto, sin consumidores |

**Brechas:** tres vocabularios de veredicto, tres esquemas de firma, dos anclas solapadas, ningún mapeo `allow/deny/ask` declarado y ninguna identidad estable de productor. La documentación de la custodia advierte que el diario del arnés y la evidencia del producto **no son intercambiables**. Por eso refuto exporta un *checkpoint*, no eventos de negocio.

## C · Lo que dicen los diarios de refuto (E4, 2026-11-20)

| | refuto | espacio de producto |
|---|---|---|
| Eventos | 8 353 | más de 200 000 |
| Encadenados | 88,3 % | ~87 % |
| Estado de la cadena | íntegra | con discontinuidades declaradas |
| `role` vacío | 100 % | 100 % |
| `session_id` vacío | 96,3 % | ~52 % |

- **Un defecto real hallado al medir.** El primer verificador partía el diario con `splitlines()`. Sobre el diario de producto encontró 24 líneas de más (U+2028/U+2029 dentro de eventos) y dio un FAIL falso de «diario reescrito». El framing es sólo `\n`. Se corrigió con prueba de regresión y control negativo.
- **Costo.** El checkpoint pesa menos de 1 KB con independencia del tamaño del diario; emitirlo y verificarlo recorre el diario una vez cada uno (lineal). Anclar eventos completos (cientos de MiB) no escala; un checkpoint sí.
- **Sin atribución.** Con `role` vacío en el 100 % de los eventos no se puede decir qué agente hizo qué. Es la siguiente deuda de identidad.

## Preguntas que siguen abiertas

1. Custodia de clave (B5): sin ella, todo checkpoint verifica como `BLOCKED` en autoría.
2. Puente DSSE → `COSE_Sign1` para SCITT, cuando haya un log que alimentar.
3. Identidad de agente para escribir en memoria externa y para poblar `role`.
4. Leer el PDF oficial de OWASP Agentic 2026 y las diferencias de autorización de MCP 2026-07-28.
