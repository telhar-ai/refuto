# G-SECURITY · lo que queda en rojo tras sacar los literales del árbol (2026-11-19)

Estado medido en el repositorio de refuto (`refuto verify --gate G-SECURITY`), después de
llevar las credenciales sintéticas de las pruebas a `tests/fixtures`:

| Antes | Después |
|---|---|
| 11 hallazgos, 6 de ellos en ficheros versionados | 3 hallazgos, **0 en ficheros versionados** |

Los tres que quedan **no están en el árbol que se publica**, y cada uno pide una decisión
distinta. Por eso esto es una propuesta y no un parche: `gates/**` y `.harness/**` están
protegidos, y las tres opciones cambian la política.

## 1 · `tests/unit/__pycache__/*.pyc`: un PAT sintético compilado (E4)

gitleaks recorre el directorio de trabajo, y ahí también entran los ficheros ignorados por
git. El `.pyc` contiene la constante `_PAT_SINTETICO` de `test_preflight_criterio.py`, que ya
se arma por concatenación en el fuente; el compilado la guarda entera.

- **Opción A, recomendada:** que gitleaks no recorra los ficheros que git ignora, igual que
  hace el escáner propio, que ya excluye `__pycache__`. Coste: un secreto real en un ignorado
  deja de verse. Pero un ignorado no sale del árbol, y el control de la puerta es «lo que entra
  al árbol, sale».
- **Opción B:** borrar `__pycache__` antes de escanear. Sí, pero vuelve a aparecer en la
  siguiente corrida de pruebas.

## 2 · `.harness/evidence/ledger.jsonl`: el diario guarda órdenes literales (E4)

Dos líneas del diario contienen un PAT sintético. Una sesión del 2026-11-01 lo tecleó en una
orden, y `policy/decision.target` guarda la orden completa. **Esto es un defecto de diseño, no
un falso positivo:** si un agente teclea un secreto real, el diario lo conserva para siempre,
encadenado por hash.

- **Opción A:** redactar en `target` las formas de credencial que ya conoce
  `core.digest.classify` antes de añadir el evento, y guardar su digest para que la decisión
  siga siendo comparable. Cambia lo que firma la cadena desde ese punto, no hacia atrás.
- **Opción B:** mantener el diario literal y excluir `.harness/evidence/` del escaneo de
  secretos. No se recomienda: oculta un riesgo real.

Las líneas ya escritas no se pueden redactar sin romper la cadena (`verificar_cadena`). Eso
exige un procedimiento de custodia, no una edición.

## 3 · trivy `NO EJECUTABLE`: no hay base de datos sin red (E4)

`~/.cache/trivy/` no existe. trivy 0.69.3 sin base de datos falla, y la puerta lo trata, con
razón, como herramienta caída: no aprueba. Se arregla con una descarga que corresponde a la
persona:

```sh
trivy fs --download-db-only     # una vez, con red
```

Después, `refuto verify --gate G-SECURITY` ejecuta trivy de verdad.
