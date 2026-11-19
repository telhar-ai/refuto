# -*- coding: utf-8 -*-
"""Republicar un commit no degrada un motor que ya se probó a sí mismo.

Medido el 2026-11-19 (E4): una corrida de `install.sh` contra un clon temporal republicó el
mismo commit que gobernaba los espacios, con `--sin-probar`. `publicar` borró la copia
verificada y la sustituyó por una sin verificar: `refuto engine show` pasó de «se probó a sí
mismo: sí» a «NO» sin que el código cambiara un byte. Además el `rmtree` dejaba a `current`
apuntando a un directorio inexistente durante la sustitución, y en ese intervalo todos los
guardianes fallaban cerrado.
"""

from __future__ import annotations

import json
import subprocess  # nosec B404
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import engine
from core.proc import TEXT_IO

RAIZ = Path(__file__).resolve().parents[2]


def _hay_git() -> bool:
    r = subprocess.run(["git", "-C", str(RAIZ), "rev-parse", "--git-dir"],  # nosec B603,B607
                       capture_output=True, **TEXT_IO)
    return r.returncode == 0


@unittest.skipUnless(_hay_git(), "no es un repositorio git (copia de `engine publish`)")
class TestNoDegrada(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dest = Path(self.tmp.name) / "engine"
        self.addCleanup(self.tmp.cleanup)
        # La suite completa tarda minutos: aquí se mide la LÓGICA de publicación, así que la
        # prueba de la copia se sustituye por un resultado fijo. Lo que se prueba es qué hace
        # `publicar` con ese resultado, no la suite.
        self.ok = mock.patch.object(engine, "_selftest",
                                    return_value={"ok": True, "codigo": 0, "resumen": "OK (fixture)"})

    def _manifiesto(self, r: dict) -> dict:
        return json.loads((Path(r["path"]) / engine.MANIFIESTO).read_text(encoding="utf-8"))

    def test_sin_probar_no_pisa_una_copia_verificada(self):
        with self.ok:
            r1 = engine.publicar(RAIZ, commit=_commit(), destino=self.dest)
        self.assertEqual(r1["estado"], "PASS", r1)
        self.assertTrue(self._manifiesto(r1)["verified"])
        r2 = engine.publicar(RAIZ, commit=_commit(), verificar=False, destino=self.dest)
        self.assertEqual(r2["estado"], "PASS", r2)
        self.assertTrue(self._manifiesto(r2)["verified"],
                        "republicar sin probar degradó un motor verificado")
        self.assertIn("ya", r2.get("motivo", ""))

    def test_verificar_si_mejora_una_copia_sin_verificar(self):
        r1 = engine.publicar(RAIZ, commit=_commit(), verificar=False, destino=self.dest)
        self.assertFalse(self._manifiesto(r1)["verified"])
        with self.ok:
            r2 = engine.publicar(RAIZ, commit=_commit(), destino=self.dest)
        self.assertTrue(self._manifiesto(r2)["verified"])

    def test_current_no_queda_sin_destino_mientras_se_borra_la_copia_vieja(self):
        with self.ok:
            engine.publicar(RAIZ, commit=_commit(), destino=self.dest)
        vigente = engine.ruta_vigente(self.dest)
        vistos = []
        real = engine.shutil.rmtree

        def espia(path, *a, **k):
            r = real(path, *a, **k)
            # Justo DESPUÉS de borrar: es ahí donde se abría el hueco.
            vistos.append(vigente.resolve().is_dir())
            return r

        # Una copia sin verificar se SUSTITUYE al verificar: es el camino que reemplaza.
        engine.publicar(RAIZ, commit=_commit(), verificar=False, destino=self.dest)
        with self.ok, mock.patch.object(engine.shutil, "rmtree", side_effect=espia):
            engine.publicar(RAIZ, commit=_commit(), destino=self.dest)
        self.assertTrue(vigente.resolve().is_dir())
        self.assertTrue(vistos, "no se borró nada: la prueba no midió la sustitución")
        self.assertNotIn(False, vistos, "`current` sin destino durante el borrado de la copia vieja")


def _commit() -> str:
    return subprocess.run(["git", "-C", str(RAIZ), "rev-parse", "HEAD"],  # nosec B603,B607
                          capture_output=True, check=True, **TEXT_IO).stdout.strip()


if __name__ == "__main__":
    unittest.main()
