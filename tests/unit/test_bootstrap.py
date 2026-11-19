# -*- coding: utf-8 -*-
"""`install.sh` y `bin/refuto`, ejecutados de verdad en un HOME vacío.

Lo que fijan, medido el 2026-11-19:
- la instalación de una línea deja un `refuto` operativo con motor publicado, sin tocar nada
  fuera de `~/.local`, y repetirla no rompe nada;
- `--json` produce un único documento legible por máquina;
- no pisa un `refuto` que no instaló;
- `bin/refuto` no se queda con un `python3` < 3.10 por ser el primero del PATH (macOS).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404 — ejecutar el instalador ES lo que hay que medir
import sys
import tempfile
import unittest
from pathlib import Path

from core.entorno_git import limpiar
from core.proc import TEXT_IO

RAIZ = Path(__file__).resolve().parents[2]
INSTALADOR = RAIZ / "install.sh"


def _entorno(home: Path) -> dict:
    env = dict(os.environ)
    limpiar(env)
    env.pop("XDG_DATA_HOME", None)
    env.pop("REFUTO_ENGINE_HOME", None)
    env["HOME"] = str(home)
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["PATH"] = os.pathsep.join([str(Path(sys.executable).parent), "/usr/bin", "/bin"])
    return env


def _hay_git() -> bool:
    """¿Esta copia es un repositorio git del que el instalador pueda clonar?

    `engine publish` prueba una copia extraída con `git archive`, que NO tiene `.git`. Ahí el
    instalador no se puede ejercer —su `--source` es este repositorio— y la propiedad no es
    falsa: es no medible. Lo destapó el propio `engine publish` del 2026-11-19, que se negó a
    activar el motor con 3 errores aquí (mismo caso que 022f733 en test_check_wiring_alcance).
    """
    if not shutil.which("git"):
        return False
    r = subprocess.run(["git", "-C", str(RAIZ), "rev-parse", "--git-dir"],  # nosec B603,B607
                       capture_output=True, **TEXT_IO)
    return r.returncode == 0


SIN_GIT = "no es un repositorio git (p. ej. la copia que `engine publish` extrae con git archive)"


@unittest.skipIf(os.name == "nt", "instalador POSIX")
@unittest.skipUnless(_hay_git(), SIN_GIT)
class TestInstalador(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "home"
        self.home.mkdir()
        self.commit = subprocess.run(["git", "-C", str(RAIZ), "rev-parse", "HEAD"],
                                     capture_output=True, check=True, **TEXT_IO).stdout.strip()

    def tearDown(self):
        self.tmp.cleanup()

    def run_sh(self, *args):
        return subprocess.run(  # nosec B603
            ["sh", str(INSTALADOR), "--source", str(RAIZ), "--ref", self.commit, *args],
            capture_output=True, env=_entorno(self.home), timeout=600, **TEXT_IO)

    def test_instala_repite_y_desinstala(self):
        p = self.run_sh("--json")
        self.assertEqual(p.returncode, 0, p.stderr)
        doc = json.loads(p.stdout)
        self.assertEqual((doc["schema"], doc["status"]), ("refuto.bootstrap/v1", "PASS"))
        self.assertEqual(doc["commit"], self.commit)
        cmd = self.home / ".local/bin/refuto"
        self.assertTrue(cmd.is_symlink())
        motor = self.home / ".local/share/refuto/engine/current"
        self.assertTrue(motor.exists(), "el motor tiene que quedar publicado")
        r = subprocess.run([str(cmd), "--help"], capture_output=True,  # nosec B603
                           env=_entorno(self.home), timeout=60, **TEXT_IO)
        self.assertEqual(r.returncode, 0, r.stderr)

        p2 = self.run_sh()
        self.assertEqual(p2.returncode, 0, p2.stderr)   # idempotente

        p3 = self.run_sh("--uninstall")
        self.assertEqual(p3.returncode, 0, p3.stderr)
        self.assertFalse(cmd.exists())
        self.assertFalse((self.home / ".local/share/refuto/src").exists())
        self.assertTrue(motor.exists(), "desinstalar no borra motores publicados")

    def test_prefijo_aislado_no_toca_el_motor_global(self):
        """El defecto del 2026-11-19: una instalación de prueba degradó el motor global."""
        pre = Path(self.tmp.name) / "aislado"
        p = self.run_sh("--prefix", str(pre), "--json")
        self.assertEqual(p.returncode, 0, p.stderr)
        doc = json.loads(p.stdout)
        self.assertEqual(doc["engine_home"], str(pre / "engine"))
        self.assertTrue((pre / "engine/current").exists())
        self.assertTrue((pre / "bin/refuto").is_symlink())
        self.assertFalse((self.home / ".local/share/refuto").exists(),
                         "una instalación aislada escribió en el almacén global")
        self.assertFalse((self.home / ".local/bin/refuto").exists())
        # El lanzador instalado usa SU almacén, no el global.
        r = subprocess.run([str(pre / "bin/refuto"), "engine", "show", "--json"],  # nosec B603
                           capture_output=True, env=_entorno(self.home), timeout=120, **TEXT_IO)
        self.assertIn(str(pre / "engine"), r.stdout + r.stderr)

    def test_simulacion_no_cambia_nada(self):
        p = self.run_sh("--dry-run", "--json")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["status"], "PASS")
        self.assertIn("simulación", p.stderr)
        self.assertEqual(list(self.home.iterdir()), [], "--dry-run escribió en HOME")

    def test_no_pisa_un_refuto_ajeno(self):
        bin_dir = self.home / ".local/bin"
        bin_dir.mkdir(parents=True)
        (bin_dir / "refuto").symlink_to("/otro/refuto")
        p = self.run_sh()
        self.assertEqual(os.readlink(bin_dir / "refuto"), "/otro/refuto")
        self.assertIn("no se pisa", p.stderr)

    def test_opcion_desconocida_es_64(self):
        p = self.run_sh("--no-existe")
        self.assertEqual(p.returncode, 64)


@unittest.skipIf(os.name == "nt", "lanzador POSIX")
class TestLanzadorEligePython(unittest.TestCase):
    def test_salta_un_python3_viejo_primero_en_el_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            falso = Path(tmp) / "python3"
            # Un «python3» que no supera la comprobación de versión, como /usr/bin/python3
            # 3.9 de macOS. Si el lanzador lo eligiera, `--help` fallaría.
            falso.write_text("#!/bin/sh\nexit 1\n")
            falso.chmod(0o755)
            env = dict(os.environ)
            env.pop("REFUTO_PYTHON", None)
            env["PATH"] = os.pathsep.join([tmp, str(Path(sys.executable).parent), "/usr/bin", "/bin"])
            p = subprocess.run([str(RAIZ / "bin/refuto"), "--help"], capture_output=True,  # nosec B603
                               env=env, timeout=60, **TEXT_IO)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("usage: refuto", p.stdout)


if __name__ == "__main__":
    unittest.main()
