"""Regresión de los incidentes 2026-11-06 y 2026-11-08: pruebas lanzadas desde un hook en un
WORKTREE heredaban GIT_DIR y reescribían la configuración compartida del repositorio real."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from core import entorno_git
from core.proc import TEXT_IO


def _git(*a, cwd, env):
    return subprocess.run(["git", *a], cwd=cwd, env=env, capture_output=True, **TEXT_IO)


class EntornoGitHeredado(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="entorno-git-"))
        base = {k: v for k, v in os.environ.items() if k not in entorno_git.variables_locales()}
        base.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
        self.base = base
        real = self.tmp / "real"
        _git("init", "-q", "-b", "main", str(real), cwd=self.tmp, env=base)
        _git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "x",
             cwd=real, env=base)
        _git("worktree", "add", "-q", str(self.tmp / "wt"), "-b", "rama", cwd=real, env=base)
        self.real = real
        # el entorno que Git exporta a un hook lanzado desde el worktree
        gd = _git("rev-parse", "--git-dir", cwd=self.tmp / "wt", env=base).stdout.strip()
        self.heredado = dict(base, GIT_DIR=gd)

    def _bare(self):
        return _git("config", "core.bare", cwd=self.real, env=self.base).stdout.strip()

    def test_control_negativo_sin_limpiar_se_reproduce_el_dano(self):
        vacio = self.tmp / "vacio"; vacio.mkdir()
        _git("init", "-q", "-b", "main", cwd=vacio, env=self.heredado)
        self.assertEqual(self._bare(), "true", "sin esto la prueba no mediría nada")

    def test_limpiando_el_entorno_el_repositorio_real_no_cambia(self):
        env = dict(self.heredado)
        self.assertIn("GIT_DIR", entorno_git.limpiar(env))
        vacio = self.tmp / "vacio"; vacio.mkdir()
        _git("init", "-q", "-b", "main", cwd=vacio, env=env)
        _git("config", "user.name", "prueba", cwd=vacio, env=env)
        _git("checkout", "-q", "-b", "ajeno", cwd=vacio, env=env)
        self.assertEqual(self._bare(), "false")
        self.assertNotEqual(_git("config", "user.name", cwd=self.real, env=self.base).stdout.strip(), "prueba")
        self.assertNotIn("ajeno", _git("branch", "--list", cwd=self.real, env=self.base).stdout)
        self.assertTrue((vacio / ".git").is_dir(), "el repo temporal se creó donde debía")

    def test_la_lista_cubre_las_de_localizacion(self):
        for v in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"):
            self.assertIn(v, entorno_git.variables_locales())


if __name__ == "__main__":
    unittest.main()
