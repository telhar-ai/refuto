# -*- coding: utf-8 -*-
"""El guardián de Kiro V3 vive en un gancho standalone, no dentro del agente."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from core import wire

RAIZ = Path(__file__).resolve().parents[2]


class TestWireKiroV3(unittest.TestCase):
    def _ws(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ws = Path(tmp.name)
        (ws / ".harness").mkdir()
        (ws / ".kiro").mkdir()
        return ws

    def test_sin_agentes_crea_gancho_standalone(self):
        ws = self._ws()
        wire.wire_kiro_agents(ws, harness_root=RAIZ)
        doc = json.loads((ws / wire.KIRO_V3_HOOK_FILE).read_text())
        pre = [h for h in doc["hooks"] if h["trigger"] == "PreToolUse"]
        self.assertEqual(pre[0]["matcher"], "*")
        self.assertIn(".harness/bin/guard", pre[0]["action"]["command"])
        self.assertTrue(wire.audit_kiro_v3(ws)["wired"])

    def test_idempotente(self):
        ws = self._ws()
        wire.wire_kiro_agents(ws, harness_root=RAIZ)
        r = wire.wire_kiro_hooks(ws)
        self.assertEqual(r[0].action, "already")

    def test_perfil_v3_no_se_reescribe(self):
        ws = self._ws()
        (ws / ".kiro" / "agents").mkdir()
        perfil = ws / ".kiro" / "agents" / "a.json"
        original = {"name": "a", "hooks": [{"trigger": "PostToolUse", "matcher": "*",
                                            "action": {"type": "command", "command": "true"}}]}
        perfil.write_text(json.dumps(original))
        wire.wire_kiro_agents(ws, harness_root=RAIZ)
        self.assertEqual(json.loads(perfil.read_text()), original)
        rep = wire.audit(ws)
        self.assertEqual(rep["wired"], rep["agents"])

    def test_gancho_deshabilitado_no_cuenta(self):
        ws = self._ws()
        wire.wire_kiro_agents(ws, harness_root=RAIZ)
        p = ws / wire.KIRO_V3_HOOK_FILE
        doc = json.loads(p.read_text())
        doc["hooks"][0]["enabled"] = False
        p.write_text(json.dumps(doc))
        self.assertFalse(wire.audit_kiro_v3(ws)["wired"])

    def test_matcher_estrecho_no_cuenta(self):
        ws = self._ws()
        wire.wire_kiro_agents(ws, harness_root=RAIZ)
        p = ws / wire.KIRO_V3_HOOK_FILE
        doc = json.loads(p.read_text())
        doc["hooks"][0]["matcher"] = "fs_write"
        p.write_text(json.dumps(doc))
        self.assertFalse(wire.audit_kiro_v3(ws)["wired"])


if __name__ == "__main__":
    unittest.main()
