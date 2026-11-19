#!/bin/sh
# Instalador de refuto. Una línea para personas, la misma con --json para máquinas y agentes:
#
#   curl -fsSL https://gitlab.com/telhar-ai/refuto/-/raw/main/install.sh | sh
#   curl -fsSL https://gitlab.com/telhar-ai/refuto/-/raw/main/install.sh | sh -s -- --json
#
# Prefiere leerlo antes de ejecutarlo (recomendado):
#
#   curl -fsSL https://gitlab.com/telhar-ai/refuto/-/raw/main/install.sh -o install.sh
#   less install.sh && sh install.sh
#
# Qué hace, en orden, y nada más:
#   1. busca un Python 3.10 o superior (en macOS /usr/bin/python3 es 3.9 y no sirve)
#   2. clona refuto —o lo actualiza si ya lo instaló este programa— en ~/.local/share/refuto/src
#   3. el juez se prueba a sí mismo (suite `selftest`, ~10 s); si falla, no instala
#   4. publica ese commit como motor (copia inmutable que ejecutan los guardianes)
#   5. enlaza ~/.local/bin/refuto
#
# El motor se publica junto al código (DIR/../engine): con --dir o --prefix en otro sitio queda
# aislado y NO sustituye al motor global. Republicar un commit que ya estaba verificado no lo
# degrada a «sin probar» (core/engine.py).
#
# Qué NO hace: no usa sudo, no escribe fuera de ~/.local (o del --prefix), no toca su perfil del shell salvo
# con --modify-path, no pisa un `refuto` que no haya instalado él, y no gobierna ningún
# espacio: eso lo hace después `refuto install` dentro de cada uno.
#
# Opciones:
#   --ref REF          rama, etiqueta o commit a instalar (por omisión: main)
#   --source URL       repositorio de origen (por omisión: https://gitlab.com/telhar-ai/refuto.git)
#   --dir DIR          dónde vive el código (por omisión: ~/.local/share/refuto/src)
#   --bin-dir DIR      dónde va el comando (por omisión: ~/.local/bin)
#   --prefix DIR       instalación AISLADA: código en DIR/src, comando en DIR/bin y motor en
#                      DIR/engine. No toca ~/.local ni el motor que gobierna sus espacios
#   --dry-run          dice qué haría y dónde, y no cambia nada
#   --full-verify      publica el motor tras la suite COMPLETA (~13 min) en vez de la rápida
#   --modify-path      añade --bin-dir al PATH en su ~/.zshrc o ~/.bashrc si falta
#   --json             un documento refuto.bootstrap/v1 en stdout; el texto va a stderr
#   --uninstall        retira el enlace y el código instalados por este programa
#   -y, --yes          sin preguntas (este programa no pregunta nada; se acepta por costumbre)
#   -h, --help         esta ayuda
#
# Códigos de salida: 0 instalado · 1 fallo · 2 requisito ausente · 64 uso incorrecto.
#
# Toda la lógica está dentro de funciones y `main` se invoca en la ÚLTIMA línea: si la descarga
# se corta a mitad, se definen funciones y no se ejecuta nada.

set -u

REFUTO_SOURCE_DEFAULT="https://gitlab.com/telhar-ai/refuto.git"
MARCA=".refuto-bootstrap"

say()  { printf '%s\n' "$*" >&2; }
ok()   { printf '  \033[32m✓\033[0m %s\n' "$*" >&2; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*" >&2; }
err()  { printf '  \033[31m✗\033[0m %s\n' "$*" >&2; }

json_str() {
  # Escapa una cadena para JSON sin depender de herramientas externas.
  printf '%s' "$1" | tr '\n\r\t' '   ' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

emit() {
  # emit <status> <exit> <mensaje> — termina, con el documento JSON si se pidió.
  _st=$1; _rc=$2; _msg=$3
  if [ "$JSON" = 1 ]; then
    printf '{\n  "schema": "refuto.bootstrap/v1",\n  "status": "%s",\n  "exit_code": %s,\n' "$_st" "$_rc"
    printf '  "message": "%s",\n' "$(json_str "$_msg")"
    printf '  "python": "%s",\n  "source": "%s",\n  "ref": "%s",\n' \
      "$(json_str "${PY:-}")" "$(json_str "$SOURCE")" "$(json_str "$REF")"
    printf '  "commit": "%s",\n  "code_dir": "%s",\n  "command": "%s",\n' \
      "$(json_str "${COMMIT:-}")" "$(json_str "$DIR")" "$(json_str "$BIN_DIR/refuto")"
    printf '  "engine_home": "%s",\n' "$(json_str "${ENGINE_HOME:-}")"
    printf '  "engine_verified": "%s",\n  "on_path": %s,\n' "$(json_str "${VERIFICADO:-}")" "${EN_PATH:-false}"
    printf '  "next": ["%s"]\n}\n' "$(json_str "${SIGUIENTE:-}")"
  fi
  exit "$_rc"
}

usage() {
  cat >&2 <<'AYUDA'
Uso: sh install.sh [--ref REF] [--source URL] [--dir DIR] [--bin-dir DIR]
                   [--full-verify] [--modify-path] [--json] [--uninstall] [-y]
Instala refuto en ~/.local (sin sudo). Detalle de cada opción: cabecera de install.sh.
AYUDA
}

find_python() {
  for c in ${REFUTO_PYTHON:-} python3 python3.15 python3.14 python3.13 python3.12 python3.11 \
           python3.10 /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do
    if command -v "$c" >/dev/null 2>&1 \
       && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
      command -v "$c"; return 0
    fi
  done
  return 1
}

do_uninstall() {
  say "refuto · desinstalación"
  if [ -L "$BIN_DIR/refuto" ] && [ "$(readlink "$BIN_DIR/refuto")" = "$DIR/bin/refuto" ]; then
    rm -f "$BIN_DIR/refuto" && ok "retirado $BIN_DIR/refuto"
  elif [ -e "$BIN_DIR/refuto" ]; then
    warn "$BIN_DIR/refuto no lo instaló este programa: no se toca"
  fi
  if [ -f "$DIR/$MARCA" ]; then
    rm -rf "$DIR" && ok "retirado $DIR"
  elif [ -d "$DIR" ]; then
    warn "$DIR no lo creó este programa: no se toca"
  fi
  say "  Los motores publicados ($ENGINE_HOME) y los espacios"
  say "  gobernados se conservan: un espacio se desgobierna con 'refuto policy unwire' dentro de él."
  SIGUIENTE=""; emit PASS 0 "desinstalado"
}

main() {
  JSON=0; REF=main; SOURCE=$REFUTO_SOURCE_DEFAULT; FULL=0; MODPATH=0; UNINSTALL=0; DRY=0
  PREFIX=""
  DIR="${XDG_DATA_HOME:-$HOME/.local/share}/refuto/src"; BIN_DIR="$HOME/.local/bin"
  while [ $# -gt 0 ]; do
    case $1 in
      --ref) REF=${2:?--ref necesita un valor}; shift ;;
      --source) SOURCE=${2:?--source necesita un valor}; shift ;;
      --dir) DIR=${2:?--dir necesita un valor}; shift ;;
      --bin-dir) BIN_DIR=${2:?--bin-dir necesita un valor}; shift ;;
      --prefix) PREFIX=${2:?--prefix necesita un valor}; shift ;;
      --dry-run) DRY=1 ;;
      --full-verify) FULL=1 ;;
      --modify-path) MODPATH=1 ;;
      --json) JSON=1 ;;
      --uninstall) UNINSTALL=1 ;;
      -y|--yes) ;;
      -h|--help) usage; exit 0 ;;
      *) err "opción desconocida: $1"; usage; emit FAIL 64 "opción desconocida: $1" ;;
    esac
    shift
  done

  if [ -n "$PREFIX" ]; then
    DIR="$PREFIX/src"; BIN_DIR="$PREFIX/bin"
  fi
  # El motor vive junto al código. En la ubicación por omisión eso ES el almacén global
  # (~/.local/share/refuto/engine); con --dir/--prefix en otro sitio, queda aislado. Antes se
  # publicaba SIEMPRE al global, y una instalación de prueba degradó el motor vigente
  # (medido el 2026-11-19). REFUTO_ENGINE_HOME explícito manda.
  ENGINE_HOME="${REFUTO_ENGINE_HOME:-$(dirname "$DIR")/engine}"
  export REFUTO_ENGINE_HOME="$ENGINE_HOME"

  if [ "$(id -u)" -eq 0 ]; then
    err "no se instala como root: todo quedaría en propiedad de root. Ejecútelo como su usuario."
    emit FAIL 2 "ejecutado como root"
  fi
  if [ "$DRY" = 1 ]; then
    say "refuto · simulación (no se cambia nada)"
    say "  código   $DIR $( [ -f "$DIR/$MARCA" ] && echo '(se actualizaría)' || echo '(se clonaría)')"
    say "  origen   $SOURCE @ $REF"
    say "  motor    $ENGINE_HOME"
    say "  comando  $BIN_DIR/refuto"
    say "  python   $(find_python || echo 'NINGUNO 3.10+: la instalación fallaría')"
    SIGUIENTE="repetir sin --dry-run"; EN_PATH=false
    case ":$PATH:" in *":$BIN_DIR:"*) EN_PATH=true ;; esac
    emit PASS 0 "simulación: nada cambió"
  fi
  [ "$UNINSTALL" = 1 ] && do_uninstall

  say "refuto · instalación"
  command -v git >/dev/null 2>&1 || { err "falta git (refuto lo usa para la procedencia)"; emit FAIL 2 "falta git"; }
  if ! PY=$(find_python); then
    err "no hay un Python 3.10 o superior."
    say "    macOS: /usr/bin/python3 es 3.9 y no sirve → 'brew install python@3.12' (o python.org)"
    say "    Linux: el paquete python3 de su distribución, 3.10+"
    SIGUIENTE="instale Python 3.10+ y repita"; emit FAIL 2 "falta Python 3.10+"
  fi
  ok "python  $PY ($("$PY" -c 'import platform; print(platform.python_version())'))"

  # 2 · código: clonar, o actualizar SÓLO lo que este programa instaló
  if [ -d "$DIR/.git" ]; then
    if [ ! -f "$DIR/$MARCA" ]; then
      err "$DIR ya existe y no lo creó este programa: no se toca. Use --dir para otro sitio."
      emit FAIL 1 "directorio ajeno"
    fi
    if [ -n "$(git -C "$DIR" status --porcelain --untracked-files=no 2>/dev/null)" ]; then
      err "$DIR tiene cambios locales: no se actualiza encima de ellos."
      emit FAIL 1 "cambios locales en el código instalado"
    fi
    git -C "$DIR" fetch --quiet --tags origin "$REF" 2>/dev/null || git -C "$DIR" fetch --quiet --tags origin \
      || { err "no se pudo traer $REF de $SOURCE"; emit FAIL 1 "fetch falló"; }
    git -C "$DIR" checkout --quiet --detach FETCH_HEAD 2>/dev/null || git -C "$DIR" checkout --quiet --detach "$REF" \
      || { err "no existe la referencia $REF"; emit FAIL 1 "referencia inexistente"; }
    ok "código  actualizado en $DIR"
  else
    if [ -e "$DIR" ] && [ -n "$(ls -A "$DIR" 2>/dev/null)" ]; then
      err "$DIR existe y no está vacío: no se toca. Use --dir para otro sitio."
      emit FAIL 1 "directorio ocupado"
    fi
    mkdir -p "$(dirname "$DIR")"
    git clone --quiet "$SOURCE" "$DIR" || { err "no se pudo clonar $SOURCE"; emit FAIL 1 "clone falló"; }
    git -C "$DIR" checkout --quiet --detach "$REF" 2>/dev/null \
      || { git -C "$DIR" fetch --quiet origin "$REF" && git -C "$DIR" checkout --quiet --detach FETCH_HEAD; } \
      || { err "no existe la referencia $REF"; emit FAIL 1 "referencia inexistente"; }
    printf 'engine_home=%s\n' "$ENGINE_HOME" > "$DIR/$MARCA"
    ok "código  clonado en $DIR"
  fi
  # Una instalación previa sin `engine_home` en la marca, o con otro: se reescribe.
  printf 'engine_home=%s\n' "$ENGINE_HOME" > "$DIR/$MARCA"
  COMMIT=$(git -C "$DIR" rev-parse HEAD)
  ok "commit  ${COMMIT%"${COMMIT#????????????}"}"

  # 3 · el juez se prueba a sí mismo antes de recibir a nadie
  if [ "$FULL" = 1 ]; then
    say "  … suite completa (~13 min) al publicar"
  else
    if ! (cd "$DIR" && "$PY" refuto.py selftest --suite selftest >/dev/null 2>&1); then
      err "la autoprueba rápida falló: no se instala un juez que no se sostiene."
      say "    detalle: cd $DIR && $PY refuto.py selftest --suite selftest"
      emit FAIL 1 "autoprueba fallida"
    fi
    ok "prueba  el juez se probó a sí mismo (suite selftest)"
  fi

  # 4 · motor publicado: lo que ejecutan los guardianes, inmutable y con procedencia
  if [ "$FULL" = 1 ]; then
    (cd "$DIR" && "$PY" refuto.py engine publish --commit "$COMMIT" >/dev/null 2>&1) \
      || { err "la publicación verificada falló: cd $DIR && $PY refuto.py engine publish"; emit FAIL 1 "publicación fallida"; }
    VERIFICADO="suite completa"
  else
    (cd "$DIR" && "$PY" refuto.py engine publish --commit "$COMMIT" --sin-probar >/dev/null 2>&1) \
      || { err "no se pudo publicar el motor: cd $DIR && $PY refuto.py engine publish --sin-probar"; emit FAIL 1 "publicación fallida"; }
    VERIFICADO="suite selftest (la completa: refuto engine publish)"
  fi
  ok "motor   publicado ($VERIFICADO)"

  # 5 · el comando
  mkdir -p "$BIN_DIR"
  if [ -e "$BIN_DIR/refuto" ] || [ -L "$BIN_DIR/refuto" ]; then
    if [ "$(readlink "$BIN_DIR/refuto" 2>/dev/null)" != "$DIR/bin/refuto" ]; then
      warn "$BIN_DIR/refuto ya existe y apunta a otro sitio ($(readlink "$BIN_DIR/refuto" 2>/dev/null || echo fichero)): no se pisa."
      say "    Este refuto queda en $DIR/bin/refuto. Para usarlo como 'refuto', retire el otro."
      LINK_OK=0
    else
      LINK_OK=1
    fi
  else
    ln -s "$DIR/bin/refuto" "$BIN_DIR/refuto"; LINK_OK=1
  fi
  [ "$LINK_OK" = 1 ] && ok "comando $BIN_DIR/refuto"

  EN_PATH=false
  case ":$PATH:" in *":$BIN_DIR:"*) EN_PATH=true ;; esac
  if [ "$EN_PATH" = false ]; then
    LINEA="export PATH=\"$BIN_DIR:\$PATH\""
    if [ "$MODPATH" = 1 ]; then
      case ${SHELL:-} in *zsh) RC="$HOME/.zshrc" ;; *) RC="$HOME/.bashrc" ;; esac
      grep -qF "$LINEA" "$RC" 2>/dev/null || printf '\n# refuto\n%s\n' "$LINEA" >> "$RC"
      ok "PATH    añadido en $RC (abra otra terminal)"
    else
      warn "$BIN_DIR no está en su PATH. Añádalo (o repita con --modify-path):"
      say "      $LINEA"
    fi
  fi

  SIGUIENTE="cd <su repositorio> && refuto install"
  say ""
  say "  Listo. Siguiente paso, dentro del repositorio que quiera gobernar:"
  say "      cd <su repositorio> && refuto install"
  emit PASS 0 "instalado"
}

main "$@"
