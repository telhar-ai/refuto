# -*- coding: utf-8 -*-
"""Codex y OpenCode reciben el guardián al instalar, y `install` dice la verdad por agente.

Medido el 2026-11-19: `refuto install` en un repositorio nuevo declaraba «cualquier forma de
abrir el agente encuentra el guardián» y, sin embargo, no escribía `.codex/hooks.json`, no
instalaba nada para OpenCode y dejaba a Kiro sin guardián si el repositorio no tenía `.kiro/`.
"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from core import wire

RAIZ = Path(__file__).resolve().parents[2]


def _ws():
    tmp = tempfile.TemporaryDirectory()
    ws = Path(tmp.name)
    (ws / ".harness").mkdir()
    return tmp, ws


class TestWireCodex(unittest.TestCase):
    def test_escribe_pretooluse_sin_matcher_y_es_idempotente(self):
        tmp, ws = _ws()
        self.addCleanup(tmp.cleanup)
        wire.wire_codex(ws, harness_root=RAIZ)
        doc = json.loads((ws / wire.CODEX_HOOKS).read_text())
        pre = doc["hooks"]["PreToolUse"]
        self.assertEqual(len(pre), 1)
        self.assertNotIn("matcher", pre[0])
        self.assertIn("HARNESS_GUARD_RUNTIME=codex", pre[0]["hooks"][0]["command"])
        self.assertTrue(wire.audit_codex(ws)["wired"])
        self.assertTrue(wire.audit_codex(ws)["human_step"], "Codex exige aprobar el gancho")
        self.assertEqual(wire.wire_codex(ws, harness_root=RAIZ)[-1].action, "already")

    def test_conserva_ganchos_ajenos(self):
        tmp, ws = _ws()
        self.addCleanup(tmp.cleanup)
        (ws / ".codex").mkdir()
        ajeno = {"type": "command", "command": "echo mio"}
        (ws / wire.CODEX_HOOKS).write_text(json.dumps(
            {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [ajeno]}]}}))
        wire.wire_codex(ws, harness_root=RAIZ)
        pre = json.loads((ws / wire.CODEX_HOOKS).read_text())["hooks"]["PreToolUse"]
        self.assertIn(ajeno, [h for g in pre for h in g["hooks"]])
        self.assertEqual(len(pre), 2)

    def test_matcher_estrecho_no_cuenta(self):
        tmp, ws = _ws()
        self.addCleanup(tmp.cleanup)
        wire.wire_codex(ws, harness_root=RAIZ)
        p = ws / wire.CODEX_HOOKS
        doc = json.loads(p.read_text())
        doc["hooks"]["PreToolUse"][0]["matcher"] = "Bash"
        p.write_text(json.dumps(doc))
        self.assertFalse(wire.audit_codex(ws)["wired"])


class TestWireOpenCode(unittest.TestCase):
    def test_plugin_sin_dependencias_y_falla_cerrado(self):
        tmp, ws = _ws()
        self.addCleanup(tmp.cleanup)
        wire.wire_opencode(ws, harness_root=RAIZ)
        js = (ws / wire.OPENCODE_PLUGIN).read_text()
        importaciones = [l for l in js.splitlines() if l.startswith("import ")]
        self.assertEqual(importaciones, ['import { spawnSync } from "node:child_process";'])
        self.assertIn('ctx.tool.hook("execute.before"', js)
        self.assertIn("throw new Error", js)          # bloquear = lanzar (medido en 2.1.1)
        self.assertIn("r.error || r.status !== 0", js)  # sin guardián, también bloquea
        self.assertIn(str(ws / wire.GUARD_LAUNCHER), js)
        self.assertTrue(wire.audit_opencode(ws)["wired"])
        self.assertEqual(wire.wire_opencode(ws, harness_root=RAIZ)[-1].action, "already")

    def test_desactivarlo_en_la_config_se_detecta(self):
        tmp, ws = _ws()
        self.addCleanup(tmp.cleanup)
        wire.wire_opencode(ws, harness_root=RAIZ)
        (ws / "opencode.json").write_text('{"plugins": ["*", "-refuto-guard"]}')
        self.assertFalse(wire.audit_opencode(ws)["wired"])


class TestOpenCodeNoSeDesengancha(unittest.TestCase):
    def test_el_agente_no_puede_tocar_su_plugin_ni_apagarlo(self):
        from core.policy import Policy
        pol = Policy.default()
        for ruta in (wire.OPENCODE_PLUGIN, ".opencode/plugins/otro.js", "opencode.json",
                     "opencode.jsonc", "sub/repo/opencode.json"):
            with self.subTest(ruta=ruta):
                self.assertTrue(pol.is_protected(ruta), f"{ruta} es escribible por el agente")


class TestInstallDiceLaVerdad(unittest.TestCase):
    def _install(self, ws: Path, agentes: list) -> dict:
        import refuto
        args = ["--workspace", str(ws), "install", "--json", "--desde-el-arbol", "--no-bind"]
        for a in agentes:
            args += ["--agent", a]
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                refuto.main(args)
            except SystemExit:
                pass
        return json.loads(out.getvalue())

    def test_json_por_runtime(self):
        tmp, ws = _ws()
        self.addCleanup(tmp.cleanup)
        doc = self._install(ws, ["claude", "kiro", "codex", "opencode", "gemini"])
        self.assertEqual(doc["schema"], "refuto.install/v1")
        rt = doc["runtimes"]
        self.assertEqual(rt["claude"]["estado"], "aplicado")
        self.assertEqual(rt["opencode"]["estado"], "aplicado")
        # Kiro sin `.kiro/` previo: antes quedaba sin guardián con «operativo».
        self.assertEqual(rt["kiro"]["estado"], "paso_humano")
        self.assertEqual(rt["codex"]["estado"], "paso_humano")
        self.assertIn("/hooks", rt["codex"]["paso_humano"])
        self.assertEqual(rt["gemini"]["estado"], "sin_guardian")
        self.assertTrue((ws / ".kiro/hooks/harness-guard.json").is_file())
        self.assertTrue(doc["next"])

    def test_upgrade_recablea_codex_y_opencode_y_kiro_compila_asterisco(self):
        from adapters.kiro import SPEC
        from core.policy import Policy
        comp = SPEC.compile_policy(Policy.default())
        hook_doc = json.loads(comp["artifacts"][".kiro/hooks/harness-guard.json"])
        self.assertEqual(hook_doc["hooks"][0]["matcher"], "*")

        import refuto
        tmp, ws = _ws()
        self.addCleanup(tmp.cleanup)
        viejo = ws.parent / "motor-viejo"
        viejo.mkdir(exist_ok=True)
        (ws / ".harness" / "harness.manifest.json").write_text(
            json.dumps({"harness": {"version": "0.2.0", "name": "demo"}}), encoding="utf-8")
        (ws / ".harness" / "policy.json").write_text(
            json.dumps({"schema": "harness.policy/v1", "name": "demo", "version": "1"}),
            encoding="utf-8")
        wire.wire_codex(ws, harness_root=viejo)
        wire.wire_opencode(ws, harness_root=viejo)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = refuto.main(["--workspace", str(ws), "upgrade", "--apply"])
        self.assertEqual(rc, 0)
        texto = buf.getvalue()
        self.assertIn("codex", texto)
        self.assertIn("opencode", texto)
        meta = json.loads((ws / ".harness/bin/installed.json").read_text(encoding="utf-8"))
        self.assertNotEqual(meta["harness_home"], str(viejo))


if __name__ == "__main__":
    unittest.main()
