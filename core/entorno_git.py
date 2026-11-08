"""Variables que LOCALIZAN un repositorio Git, y cómo quitárselas a un proceso.

Por qué existe (medido 2026-11-06 y 2026-11-08): un hook de Git exporta `GIT_DIR` y
compañía. En un WORKTREE, `GIT_DIR` apunta a `.git/worktrees/<n>` y la configuración
es la COMPARTIDA. Las pruebas que lanzan `git init`/`git config`/`git checkout` en un
directorio temporal heredaban ese entorno y operaban sobre el repositorio real:
`core.bare=true`, `user.name=prueba`, ramas creadas. Reproducido en caja de arena.
"""
from __future__ import annotations

import os
import subprocess  # nosec B404 — consultar a git su propia lista
from collections.abc import MutableMapping

from core.proc import TEXT_IO

# Respaldo si `git` no responde: la salida de `git rev-parse --local-env-vars` (git 2.5x).
_RESPALDO = (
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_CONFIG", "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT", "GIT_OBJECT_DIRECTORY", "GIT_DIR", "GIT_WORK_TREE",
    "GIT_IMPLICIT_WORK_TREE", "GIT_GRAFT_FILE", "GIT_INDEX_FILE", "GIT_NO_REPLACE_OBJECTS",
    "GIT_REPLACE_REF_BASE", "GIT_PREFIX", "GIT_INTERNAL_SUPER_PREFIX", "GIT_SHALLOW_FILE",
    "GIT_COMMON_DIR",
)


def variables_locales() -> tuple[str, ...]:
    try:
        p = subprocess.run(["git", "rev-parse", "--local-env-vars"],  # nosec B603,B607
                           capture_output=True, **TEXT_IO, timeout=10, cwd="/")
        vs = tuple(v for v in p.stdout.split() if v.startswith("GIT_"))
        return tuple(sorted(set(vs) | set(_RESPALDO)))
    except (OSError, subprocess.SubprocessError):
        return _RESPALDO


def limpiar(env: MutableMapping[str, str] | None = None) -> list[str]:
    """Quita del entorno (por omisión, el del proceso) las variables que localizan un
    repositorio. Devuelve las que había, para poder decirlo."""
    env = os.environ if env is None else env
    quitadas = [k for k in variables_locales() if k in env]
    for k in quitadas:
        del env[k]
    return quitadas
