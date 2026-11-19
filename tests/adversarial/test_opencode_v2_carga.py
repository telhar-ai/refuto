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

RAIZ = Path(__file__).resolve().parents[2]
CLAVE = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890abcdef\n-----END RSA PRIVATE KEY-----"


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


if __name__ == "__main__":
    unittest.main()
