# -*- coding: utf-8 -*-
"""OpenCode 2.x: el guardián tiene que leer la carga que el plugin recibe de verdad.

Medido el 2026-11-19 contra OpenCode 2.1.1 con un plugin en `.opencode/plugins/` que volcaba
el evento de `ctx.tool.hook("execute.before")`:

    {"tool":"write","sessionID":"…","agent":"build","id":"…","input":{"path":"…","content":"x"}}
    {"tool":"execute","input":{"code":"…"}}

`_SHAPES["opencode"]` sólo conocía `args.filePath`/`args.path` (forma 1.x). Con la carga 2.x
el hecho salía con el campo `input` lleno y sin ruta reconocida.
"""

from __future__ import annotations

import json
import subprocess  # nosec B404 — lanzar el guardián real ES lo que hay que medir
import sys
import tempfile
import unittest
from pathlib import Path

from core.guard import normalize
from core.proc import TEXT_IO
from tests.fixtures import PEM_SINTETICA

RAIZ = Path(__file__).resolve().parents[2]
# Forma de clave privada, armada en `tests/fixtures` para que el escáner del propio
# repositorio (G-SECURITY) no la lea como credencial del árbol.
CLAVE = PEM_SINTETICA


def _decidir(carga: dict) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        ws = Path(tmp)
        (ws / ".harness").mkdir()
        carga = {"sessionID": "ses_t", "agent": "build", "cwd": str(ws), **carga}
        p = subprocess.run(  # nosec B603
            [sys.executable, "-m", "core.guard", "--runtime", "opencode", "--stdin",
             "--workspace", str(ws)],
            input=json.dumps(carga), capture_output=True, cwd=str(RAIZ), timeout=120, **TEXT_IO)
        return p.returncode


class TestOpenCodeV2Carga(unittest.TestCase):
    def test_write_a_ruta_protegida_se_bloquea(self):
        self.assertNotEqual(_decidir({"tool": "write",
                                      "input": {"path": ".harness/policy.json", "content": "x"}}), 0)

    def test_edit_con_clave_se_bloquea(self):
        self.assertNotEqual(_decidir({"tool": "edit",
                                      "input": {"path": "nota.md", "oldString": "a",
                                                "newString": CLAVE}}), 0)

    def test_shell_denegado_se_bloquea(self):
        self.assertNotEqual(_decidir({"tool": "shell", "input": {"command": "sudo ls"}}), 0)

    def test_lo_legitimo_pasa(self):
        self.assertEqual(_decidir({"tool": "write",
                                   "input": {"path": "nota.md", "content": "hola"}}), 0)
        self.assertEqual(_decidir({"tool": "read", "input": {"path": "README.md"}}), 0)

    def test_normaliza_forma_2x(self):
        h = normalize("opencode", {"tool": "edit",
                                   "input": {"path": "x.md", "oldString": "a", "newString": "b"}})
        self.assertTrue(h["escribe"])
        self.assertEqual((h["path"], h["content"]), ("x.md", "b"))
        h = normalize("opencode", {"tool": "shell", "input": {"command": "ls"}})
        self.assertEqual(h["command"], "ls")

    def test_forma_1x_sigue_leyendose(self):
        h = normalize("opencode", {"tool": "write", "args": {"filePath": "x.md", "content": "c"}})
        self.assertEqual((h["path"], h["content"]), ("x.md", "c"))

    def test_read_y_busquedas_politica_se_permiten(self):
        for carga in (
            {"tool": "read", "input": {"path": ".harness/policy.json"}},
            {"tool": "read", "input": {"path": "/tmp/externo-ok/nota.txt"}},
            {"tool": "glob", "input": {"pattern": "*.md"}},
            {"tool": "grep", "input": {"pattern": "policy", "path": ".harness/policy.json"}},
        ):
            with self.subTest(carga=carga):
                self.assertEqual(_decidir(carga), 0, f"lectura bloqueada: {carga}")

    def test_read_y_grep_secreto_y_read_sin_ruta_se_bloquean(self):
        for carga in (
            {"tool": "read", "input": {"path": ".env"}},
            {"tool": "read", "input": {}},
            {"tool": "grep", "input": {"pattern": "KEY", "path": ".env"}},
        ):
            with self.subTest(carga=carga):
                self.assertNotEqual(_decidir(carga), 0)

    def test_patch_en_patchText_se_audita_como_sobre(self):
        anadido = "\n".join(f"+{linea}" for linea in CLAVE.splitlines())
        malo_ruta = "*** Begin Patch\n*** Update File: .harness/policy.json\n+{}\n*** End Patch"
        malo_clave = f"*** Begin Patch\n*** Add File: src/a.ts\n{anadido}\n*** End Patch"
        limpio = "*** Begin Patch\n*** Add File: src/a.ts\n+const u = `${base}/x`;\n*** End Patch"
        self.assertNotEqual(_decidir({"tool": "patch", "input": {"patchText": malo_ruta}}), 0)
        self.assertNotEqual(_decidir({"tool": "patch", "input": {"patchText": malo_clave}}), 0)
        self.assertEqual(_decidir({"tool": "patch", "input": {"patchText": limpio}}), 0)

    def test_post_result_opencode_extrae_exit(self):
        from core.guard import resultado_de
        r = resultado_de({"tool": "shell", "result": {"metadata": {"exit": 0, "status": "completed"}}})
        self.assertTrue(r["ok"])
        self.assertEqual(0, r["exit_code"])
        self.assertEqual("result", r["forma"])


if __name__ == "__main__":
    unittest.main()
