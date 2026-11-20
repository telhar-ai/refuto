# ADR-0025 · Dos puertos agnósticos: evidencia que se atestigua y memoria que se cita

**Estado:** aceptado para su primera implementación (2026-11-20) · **Revisa:** ADR-0009, ADR-0010, ADR-0017 · **No toca:** custodia de clave (B5, sigue `BLOCKED`)

## Contexto medido

Investigación del 2026-11-20 (informes en `docs/research/2026-11-20-evidencia-y-memoria.md`):

- **Diarios reales.** refuto: 8 353 eventos, 88,3 % encadenados, cadena íntegra. Un espacio de producto real: más de 200 000 eventos, con discontinuidades declaradas. `role` vacío en el 100 % y `session_id` vacío en el 52–96 % de los eventos: hoy **no se puede atribuir un evento a un agente**. Ninguna ancla activa (E4).
- **Evidencia del ecosistema.** Tres vocabularios de veredicto, tres esquemas de firma y dos anclas solapadas (cadena lineal de refuto + Concordia; Merkle + Rekor del lado de producto). Ningún documento define el mapeo `allow/deny/ask → permit/deny/defer`. El servicio de custodia no está desplegado (E1).
- **Memoria del ecosistema.** El sobre es CloudEvents con bitemporalidad parcial (`time` del productor, `received_at` del servidor, ventanas de validez internas), supersesión que conserva lo reemplazado, aislamiento por inquilino con RLS. Sin cadena ni firma. Lectura por MCP con un scope `…:read`; escritura sin identidad de agente (E1).
- **Frontera externa.** El sobre interoperable para atestaciones es **in-toto Statement v1 dentro de DSSE**: admite varias firmas, firma el `payloadType` y no depende de canonicalizar el JSON. SCITT (RFC 9943) usa COSE_Sign1, que no es equivalente. Los ataques a memoria (AgentPoison, MINJA, «sleeper») entran por **contenido**, no por el transporte: firmar prueba origen, no veracidad. El servidor de memoria MCP de referencia no guarda autor, tiempo ni procedencia (VERIFIED, ver investigación).

## Decisión

**Dos puertos, nunca uno.** La evidencia no se corrige y la memoria sí envejece (`core/memory.py` ya lo dice). La memoria puede *referenciar* evidencia; la evidencia no depende de la memoria.

### Puerto de evidencia — `core/atestacion.py`

1. Lo que sale de refuto hacia cualquier sistema de evidencia (Vestigium, Rekor, SCITT, un auditor) es un **checkpoint del diario** como in-toto Statement v1 en un sobre DSSE:
   - `subject`: la cabeza del diario, `{"sha256": h_n}`.
   - `predicateType`: `urn:refuto:predicate:ledger-checkpoint:v1`.
   - `predicate`: tamaño, génesis, estado de la cadena y sus discontinuidades, motor (`engine_digest`), y la huella del espacio (sha-256 de su ruta, **no la ruta**).
   - No se exportan eventos: anclar 220 MiB no escala y los eventos llevan argumentos que pueden ser sensibles. El checkpoint basta para detectar reescritura frente a un tercero.
2. **Sin firma mientras B5 no se decida.** `signatures: []`. El verificador lo trata como `BLOCKED` («integridad sin autoría»), nunca como `PASS`. refuto sabe **verificar** Ed25519 y no firma (ADR-0017 retiró la firma artesanal).
3. **Verificación independiente del productor:** el verificador recalcula la PAE de DSSE sobre los bytes recibidos, sin reparsear tras verificar, comprueba cada firma contra claves que **el verificador** confía (nunca las que trae el sobre) y vuelve a leer el diario para confirmar que el evento `size` tiene la huella del `subject`.
4. **Vocabulario puente declarado, no implícito:** `allow→permit`, `deny→deny`, `ask→defer`; hash hexadecimal → `sha256:<hex>`. Es una tabla de una sola fuente con pruebas.

### Puerto de memoria — `core/memoria_puerto.py`

1. Un **proveedor** declara sus **capacidades** (lectura, escritura, invalidación, procedencia, validez temporal, aislamiento de inquilino). Lo que no declara queda `UNKNOWN`; **nunca se rellena**. Inventar procedencia es el anti-patrón que este puerto existe para impedir.
2. Todo recuerdo se normaliza a un `Recuerdo` con `contenido`, `proveedor`, `productor`, `origen`, `tiempo_evento`, `tiempo_registro`, `valido_desde`/`valido_hasta`, `citas`, `evidencia_ref` y `estado`. Se entrega **como dato**, marcado `trato: "dato-no-instruccion"`.
3. **Proveedores:** `local` (la memoria en capas de refuto) y `mcp` (cualquier servidor MCP stdio, con la herramienta y el mapeo de campos **declarados en el manifiesto** bajo `memory.providers`). Así entran la memoria del producto vía su puente, el servidor de referencia, o un tercero, sin código por proveedor.
4. **Cada consulta deja evidencia:** un evento `memory/recall` con el proveedor, la **huella** de la consulta (no su texto), el número y la huella de los resultados y el estado. Es el enlace memoria→evidencia: después se puede probar qué recordó el agente y de dónde.
5. **Escritura gobernada:** sólo el proveedor local escribe hoy. Lo escrito desde un origen no confiable (`herramienta`, `externo`, `modelo`) entra en **cuarentena** y no se devuelve en una consulta salvo que se pida. Escribir en un proveedor externo es `BLOCKED` hasta que exista una identidad de agente que lo autorice.
6. **Estados:** resultados → `PASS`; cero resultados → `NOT_APPLICABLE` (ámbito vacío no aprueba); proveedor no declarado o sin la capacidad → `BLOCKED`; proveedor caído o respuesta ilegible → `INCONCLUSIVE`. Nunca `PASS` con nada.

## Alternativas descartadas

| Alternativa | Por qué no |
|---|---|
| Un único «almacén de contexto» para memoria y evidencia | Una evidencia editable no prueba nada; una memoria inmutable no sirve para razonar |
| Exportar el diario completo a cada backend | 220 MiB, argumentos sensibles, y el backend se vuelve custodio de datos que no necesita |
| COSE_Sign1 como sobre primario | Compatible con SCITT pero no admite varias firmas como DSSE; el puente DSSE→COSE se decide cuando haya un log SCITT real que alimentar |
| Un adaptador con código por proveedor de memoria | No escala; el mapeo declarado cubre MCP, que es el transporte común de todos los candidatos medidos |
| Firmar ya con una clave local | Repetiría el error que ADR-0017 retiró y adelantaría una decisión de custodia sin modelo de amenaza |

## Consecuencias

- Un tercero puede detectar reescritura del diario **si guarda el checkpoint fuera del árbol**. Sin firma no puede saber quién lo emitió: eso se declara, no se oculta.
- La memoria del producto y la de terceros entran por la misma puerta, con el mismo rastro y las mismas reglas de confianza.
- Atribuir eventos a un agente sigue sin resolver (`role` vacío): es la siguiente deuda de identidad, no la tapa este ADR.

## Qué haría cambiar esta decisión

- Una decisión de custodia (B5): se añaden firmas al mismo sobre, sin cambiar el formato.
- Un log SCITT operativo: se añade el puente DSSE→COSE_Sign1.
- Un proveedor de memoria que no hable MCP: se añade un transporte al puerto, no un proveedor especial.
