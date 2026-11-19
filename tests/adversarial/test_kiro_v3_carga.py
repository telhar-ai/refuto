# -*- coding: utf-8 -*-
"""Kiro CLI V3: el guardián tiene que leer la carga que V3 manda de verdad.

Medido el 2026-11-19 contra kiro-cli 3.5.0 (motor v3), con un gancho `PreToolUse` standalone
en `.kiro/hooks/*.json` que volcaba su STDIN:

    {"tool_name":"fs_write","tool_input":{"path":"…","text":"hello"}}
    {"tool_name":"str_replace","tool_input":{"path":"…","oldStr":"…","newStr":"…","replace_all":false}}
    {"tool_name":"execute_bash","tool_input":{"command":"…","cwd":"…", …}}
    {"tool_name":"read_file","tool_input":{"path":"…"}}

El defecto: `_SHAPES["kiro"]` no conocía `text` ni `newStr`, y `_ESCRITURA["kiro"]` no
conocía `str_replace`. Con eso una clave privada escrita por V3 pasaba el escaneo de
contenido (`block_secret_content`) sin que nadie la mirara, y `str_replace` no se trataba
como escritura.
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
        carga = {"session_id": "sess_t", "hook_event_name": "PreToolUse", "cwd": str(ws), **carga}
        p = subprocess.run(  # nosec B603
            [sys.executable, "-m", "core.guard", "--runtime", "kiro", "--stdin",
             "--workspace", str(ws)],
            input=json.dumps(carga), capture_output=True, cwd=str(RAIZ), timeout=120, **TEXT_IO)
        return p.returncode


class TestKiroV3Carga(unittest.TestCase):
    def test_fs_write_text_se_escanea(self):
        self.assertEqual(_decidir({"tool_name": "fs_write",
                                   "tool_input": {"path": "nota.md", "text": CLAVE}}), 2)

    def test_str_replace_newstr_se_escanea(self):
        self.assertEqual(_decidir({"tool_name": "str_replace",
                                   "tool_input": {"path": "nota.md", "oldStr": "a",
                                                  "newStr": CLAVE, "replace_all": False}}), 2)

    def test_str_replace_es_escritura(self):
        h = normalize("kiro", {"tool_name": "str_replace",
                               "tool_input": {"path": "x.md", "oldStr": "a", "newStr": "b"}})
        self.assertTrue(h["escribe"])
        self.assertEqual(h["content"], "b")

    def test_fs_write_text_es_contenido(self):
        h = normalize("kiro", {"tool_name": "fs_write",
                               "tool_input": {"path": "x.md", "text": "hola"}})
        self.assertTrue(h["escribe"])
        self.assertEqual(h["content"], "hola")

    def test_lo_legitimo_sigue_pasando(self):
        self.assertEqual(_decidir({"tool_name": "fs_write",
                                   "tool_input": {"path": "nota.md", "text": "hola"}}), 0)
        self.assertEqual(_decidir({"tool_name": "str_replace",
                                   "tool_input": {"path": "nota.md", "oldStr": "a",
                                                  "newStr": "b", "replace_all": False}}), 0)
        self.assertEqual(_decidir({"tool_name": "read_file",
                                   "tool_input": {"path": "README.md"}}), 0)

    def test_str_replace_sin_ruta_no_aprueba(self):
        self.assertNotEqual(_decidir({"tool_name": "str_replace",
                                      "tool_input": {"oldStr": "a", "newStr": "b"}}), 0)

    def test_read_file_politica_y_fuera_del_espacio_se_permiten(self):
        """Leer `.harness/policy.json` o archivos fuera del espacio NO es una escritura."""
        for carga in (
            {"tool_name": "read_file", "tool_input": {"path": ".harness/policy.json"}},
            {"tool_name": "fs_read", "tool_input": {"path": ".harness/policy.json"}},
            {"tool_name": "read_file", "tool_input": {"path": "/tmp/externo-ok/nota.txt"}},
            {"tool_name": "glob", "tool_input": {"pattern": "*.md"}},
            {"tool_name": "grep", "tool_input": {"pattern": "x", "path": ".harness/policy.json"}},
        ):
            with self.subTest(carga=carga["tool_name"]):
                self.assertEqual(_decidir(carga), 0, f"lectura bloqueada: {carga}")

    def test_read_file_secreto_y_sin_ruta_se_bloquean(self):
        for carga in (
            {"tool_name": "read_file", "tool_input": {"path": ".env"}},
            {"tool_name": "read_file", "tool_input": {}},
            {"tool_name": "grep", "tool_input": {"pattern": "KEY", "path": ".env"}},
        ):
            with self.subTest(carga=carga):
                self.assertNotEqual(_decidir(carga), 0)


if __name__ == "__main__":
    unittest.main()
