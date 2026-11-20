# -*- coding: utf-8 -*-
"""G-POLICY juzga la política que se APLICA, por el camino que los ganchos ejecutan.

Llega con `docs/remediation/g-policy-v3-launcher.patch`. Cada prueba lleva su control
negativo: contra la puerta anterior (`Policy.from_dict`, `-m core.guard`, sin auditar agentes)
las marcadas «antes: PASS» aprobaban.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from core import wire
from core.context import Context
from gates import g_policy

RAIZ = Path(__file__).resolve().parents[2]


class _Espacio(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Path(self.tmp.name)
        (self.ws / ".harness").mkdir()
        (self.ws / ".harness" / "policy.json").write_text(
            json.dumps({"schema": "harness.policy/v1", "version": "1"}), encoding="utf-8")

    def lanzador(self):
        wire._instalar_lanzador(self.ws, RAIZ, runtime="claude", dry_run=False)

    def run_gate(self):
        return g_policy.run(Context(workspace=self.ws))


class TestPoliticaEfectiva(_Espacio):
    def test_herencia_irresoluble_es_fail(self):
        """Antes: PASS (`from_dict` ignoraba `extends`, el guardián lo deniega todo)."""
        self.lanzador()
        (self.ws / ".harness" / "policy.json").write_text(json.dumps(
            {"schema": "harness.policy/v1", "version": "1", "extends": "no-existe.json"}),
            encoding="utf-8")
        r = self.run_gate()
        self.assertEqual(r.status, "FAIL")
        self.assertTrue(any("política efectiva" in f.message for f in r.findings), r.findings)


class TestLanzadorReal(_Espacio):
    def test_sin_lanzador_es_fail(self):
        """Antes: PASS (se probaba `-m core.guard` del árbol, no lo que invocan los ganchos)."""
        r = self.run_gate()
        self.assertEqual(r.status, "FAIL")
        self.assertTrue(any("lanzador" in f.message for f in r.findings), r.findings)

    def test_lanzador_sano_pasa(self):
        self.lanzador()
        r = self.run_gate()
        self.assertEqual(r.status, "PASS", [f.message for f in r.findings])

    def test_lanzador_que_lo_bloquea_todo_no_es_un_guardian_sano(self):
        """Fallar cerrado no es funcionar: el motor ausente bloquea también lo legítimo."""
        self.lanzador()
        guard = self.ws / ".harness" / "bin" / "guard"
        texto = guard.read_text(encoding="utf-8")
        guard.write_text(texto.replace('HARNESS_HOME="', 'HARNESS_HOME="/no/existe/', 1),
                         encoding="utf-8")
        r = self.run_gate()
        self.assertEqual(r.status, "FAIL")
        self.assertTrue(any("lo bloquea TODO" in f.message for f in r.findings), r.findings)


class TestAgentesEnUso(_Espacio):
    def test_agente_usado_sin_guardian_es_fail(self):
        """Antes: PASS (no se auditaba ningún agente)."""
        self.lanzador()
        (self.ws / ".codex").mkdir()
        r = self.run_gate()
        self.assertEqual(r.status, "FAIL")
        self.assertTrue(any(f.where == "codex" for f in r.findings), r.findings)

    def test_agente_usado_y_enganchado_pasa_y_declara_el_paso_humano(self):
        self.lanzador()
        wire.wire_codex(self.ws, harness_root=RAIZ)
        r = self.run_gate()
        self.assertEqual(r.status, "PASS", [f.message for f in r.findings])
        self.assertTrue(any("/hooks" in o for o in r.observations), r.observations)

    def test_kiro_v3_ya_no_es_politica_heredada(self):
        """`.kiro/hooks/` con el guardián es el sitio CORRECTO desde Kiro CLI V3."""
        self.lanzador()
        wire.wire_kiro_hooks(self.ws)
        r = self.run_gate()
        self.assertEqual(r.status, "PASS", [f.message for f in r.findings])
        self.assertFalse(any(".kiro/hooks" in o for o in r.observations), r.observations)
        self.assertGreaterEqual(r.scope.examined, 2)


if __name__ == "__main__":
    unittest.main()
