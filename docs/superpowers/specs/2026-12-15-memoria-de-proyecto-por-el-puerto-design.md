# Memoria de proyecto de TELHAR por el puerto de memoria

**Fecha:** 2026-12-15 · **Estado:** especificación, sin implementar · **Espacio:** refuto ·
**Depende de:** ADR-0025 (puertos agnósticos de evidencia y memoria)

## 1. Intención

Un espacio gobernado por refuto cuyo agente ya trabaja con la **memoria de proyecto** de TELHAR
debe poder consultarla **por el puerto de memoria de refuto** (`refuto memory recall --provider
P`). Así, cada consulta deja su huella en el diario y cada recuerdo sale marcado como dato y no
como instrucción. Hoy esa memoria sólo la consume el runtime del agente, a través de su propio
cliente MCP. refuto no ve ni qué se recordó ni de dónde salió.

Esta especificación fija **dónde termina refuto**. La conexión la necesitan dos dueños, y
mezclar sus responsabilidades es el error que se quiere evitar.

## 2. Hechos medidos que condicionan el diseño

Medido el 2026-12-15 en macOS arm64, leyendo el código y la configuración, sin efectos.

| # | Hecho | Nivel |
|---|---|---|
| H1 | El puerto (`core/memoria_puerto.py`) sólo conoce dos proveedores: `local` y `mcp` **stdio**. | E2 |
| H2 | La memoria de proyecto se sirve por **MCP HTTP** en `<borde>/mcp/memoria-proyecto`, con OAuth 2.1 PKCE y `resource`. | E1 (configuración de cliente) |
| H3 | El espacio al que se llega lo fija el **`client_id`**: hay un cliente público por espacio. Con el cliente de un espacio, pedir otro da `project_space_out_of_scope`. | E4 (medido por el operador) |
| H4 | El cliente de TELHAR (`telhar-cli memory login`) guarda el *refresh token* en su propio almacén. `telhar-cli memory arranque` lo renueva sin interacción (`--sso-url`, `--client-id`). | E2 (`--help`) |
| H5 | `telhar-cli mcp-server` es un sidecar de **ejecución de herramientas**. No expone la memoria de proyecto. | E2 (`--help`) |
| H6 | Existe un puente stdio de TELHAR (`mneme_recall`), pero lee la memoria **del producto**, es decir, los episodios de chat, **no** la de proyecto. Su propia cabecera registra un `403 insufficient_scope` con la identidad de persona (2026-11-17). | E1 |
| H7 | El runtime principal guarda el token OAuth de MCP con la clave `nombre del servidor + huella(type, url, headers)`, sin `client_id`. Por eso dos espacios con el mismo nombre de servidor y la misma URL se pisan el token. | E2 (lectura del binario por el operador) |
| H8 | `harness.manifest.json`, donde se declaran los proveedores, es un artefacto protegido: lo escribe una persona, no el agente. | E3 (guardián) |

## 3. Fronteras

| Responsabilidad | Dueño | Por qué no es de refuto |
|---|---|---|
| Identidad, login con passkey, renovación del token | TELHAR (`telhar-cli`) | Si refuto fuera cliente OAuth, tendría que registrarse un cliente en el SSO por cada espacio (emisión de autoridad, que es un acto humano) y custodiar un *refresh token*. refuto gobierna credenciales; no las posee. |
| Elegir el espacio | TELHAR (el `client_id`) | La autoridad sobre el inquilino la decide el token (H3), no un parámetro que refuto pudiera rellenar. |
| Transporte HTTP + OAuth | TELHAR, como adaptador **stdio** | Así el puerto se queda en un único transporte medido (H1), y ADR-0025 §«consecuencias» ya prevé que un transporte nuevo es un adaptador, no un proveedor especial. |
| Declarar el proveedor | Una persona, en el manifiesto (H8) | Es configuración de gobierno. |
| Mapear el resultado a `Recuerdo`, poner `UNKNOWN` donde falte un dato, dejar huella en el diario y marcar el recuerdo como dato | **refuto** | Es exactamente lo que hace el puerto hoy. |
| Escribir en la memoria de proyecto | **Nadie desde refuto** | Escribir fuera es `BLOCKED` (ADR-0025) mientras no exista una identidad de agente que lo autorice. Las escrituras de TELHAR pasan por su propio acto de aprobación con passkey. |

## 4. Diseño recomendado

```
refuto memory recall --provider proyecto
   └─ puerto (stdio) ──► telhar-cli memory servir-lectura --url … --espacio … --client-id …
                           └─ HTTP + OAuth (token renovado del almacén de telhar-cli)
                                 └─► <borde>/mcp/memoria-proyecto
```

1. **En TELHAR:** un subcomando de sólo lectura (nombre provisional `memory servir-lectura`) que
   arranque un servidor MCP stdio y reenvíe al recurso HTTP **sólo** las herramientas de
   lectura. Usa el mismo almacén y la misma renovación que `memory arranque` (H4). El token
   nunca sale del proceso.
2. **En refuto:** ningún código nuevo de transporte. El proveedor se declara así:

   ```json
   "memory": {"providers": {"proyecto": {
     "transport": "mcp", "command": "telhar-cli",
     "args": ["memory", "servir-lectura", "--url", "<borde>/mcp/memoria-proyecto",
              "--espacio", "<espacio>", "--client-id", "<cliente-del-espacio>"],
     "tools": {"recall": "<herramienta de lectura>"},
     "arguments": {"recall": {"consulta": "{query}", "k": "{k}"}},
     "fields": {"contenido": "…", "citas": "…", "productor": "…"},
     "capabilities": {"read": true, "write": false, "provenance": true,
                      "tenant_isolation": true}}}}
   ```

   `fields` y el nombre de la herramienta quedan **sin rellenar a propósito**. Se toman del
   esquema que publique el adaptador, no de una suposición: un campo mal mapeado produce
   procedencia falsa, y esa procedencia falsa saldría del puerto marcada como medida.
3. **Prueba de contrato en refuto** cuando el esquema exista: un doble stdio que devuelva la
   forma real, y la comprobación de que todo campo no declarado sale `UNKNOWN`.

### Alternativa descartada: transporte HTTP en el puerto con el token de una variable de entorno

Es más corta en refuto, pero obliga a que algo **imprima el token** para meterlo en el entorno
(el contrario de H4, que lo mantiene dentro del proceso). Y mueve a refuto la caducidad y la
renovación, con lo que habría dos copias de esa regla y, por tanto, dos respuestas a «¿sigo
dentro?». Se descarta mientras no exista un adaptador stdio. Si algún día existe un servidor
de memoria sin adaptador, el transporte HTTP se añade con su propia especificación.

## 5. Criterios de aceptación

| # | Criterio | Estado hoy |
|---|---|---|
| A1 | `refuto memory providers` lista `proyecto` con `read: true`, `write: false`. | NOT_RUN: falta el adaptador |
| A2 | `refuto memory recall --provider proyecto "x"` devuelve recuerdos con `trato: dato-no-instruccion` y deja un evento `memory/recall` con la huella de la consulta y de cada resultado, **no su texto**. | NOT_RUN |
| A3 | Consulta **cruzada negativa**: con el cliente del espacio A, pedir el espacio B no devuelve recuerdos y el estado no es `PASS`. | NOT_RUN |
| A4 | Sin login o con el token caducado y sin almacén, el estado es `BLOCKED` con `next` (protocolo de tres caras), nunca una lista vacía con `PASS`. | NOT_RUN |
| A5 | Ningún token aparece en el diario, en la salida ni en el entorno de refuto (prueba con un centinela). | NOT_RUN |
| A6 | `memory remember --provider proyecto` sale `BLOCKED` y no escribe nada. | **FAIL medido** el 2026-12-15: escribía en la memoria local y salía 0. Corregido en la misma rama; E3 (`TestRememberNoIgnoraElProveedor`) |

## 6. Lo que esta especificación no resuelve

- **El alta del espacio**, que es un acto humano (SSO, gateway, mneme y autoridad). Mientras no
  exista, ningún criterio de §5 puede pasar de `NOT_RUN`. Y el espacio por defecto **no** debe
  recibir datos de un tercero solo porque sea el que ya está conectado.
- **El nombre del servidor en el runtime del agente** (H7). Cada espacio necesita un nombre de
  servidor propio o los tokens se pisan. Es configuración del cliente, no de refuto.
- **La escritura**: sigue `BLOCKED` (§3).
