# -*- coding: utf-8 -*-
"""El diario es JSON Lines delimitado SOLO por '\\n' (0x0A).

`str.splitlines()` corta además en U+2028, U+2029, U+0085, \\x1c-\\x1e, \\x0b, \\x0c y
'\\r': caracteres que JSON admite SIN escapar dentro de una cadena (salvo los < 0x20,
que json.dumps escapa). Un evento legítimo con U+2028 —un comando que lo contenga y
pase por el guardián— partía la línea en dos, `verificar_cadena` declaraba el diario
ROTO y `read_events` perdía el evento en silencio. Medido el 2026-11-06 sobre el diario
de telhar: 133 573 registros por '\\n', 133 578 por splitlines(), 0 JSON inválidos.

Esta prueba fija el framing, no la integridad: un diario íntegro con separadores
Unicode debe verificar INTEGRA, y los bytes no se tocan al verificar.
"""
from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from core import evidence as ev

SEPARADORES = {"U+2028": "\u2028", "U+2029": "\u2029", "U+0085": "\u0085",
               "\\x1c": "\x1c", "\\x1d": "\x1d", "\\x1e": "\x1e", "\\x0b": "\x0b",
               "\\x0c": "\x0c", "\\r": "\r"}


class DiarioConSeparadoresUnicode(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name)
        (self.ws / ".harness" / "evidence").mkdir(parents=True)

    def tearDown(self):
        self._tmp.cleanup()

    def _bytes(self) -> bytes:
        return ev.ledger_path(self.ws).read_bytes()

    def test_cada_separador_dentro_de_una_cadena_no_rompe_la_cadena(self):
        for nombre, sep in SEPARADORES.items():
            ev.append_event(self.ws, {"kind": "guardian", "cmd": f"echo a{sep}b", "sep": nombre})
        ev.append_event(self.ws, {"kind": "fin"})
        antes = hashlib.sha256(self._bytes()).hexdigest()
        r = ev.verificar_cadena(self.ws)
        self.assertEqual(r["estado"], ev.INTEGRA, r.get("motivo"))
        self.assertEqual(r["eventos"], len(SEPARADORES) + 1)
        self.assertEqual(hashlib.sha256(self._bytes()).hexdigest(), antes, "verificar no reescribe el diario")

    def test_read_events_no_pierde_eventos_con_separadores(self):
        for nombre, sep in SEPARADORES.items():
            ev.append_event(self.ws, {"kind": "guardian", "cmd": f"x{sep}y", "sep": nombre})
        leidos = ev.read_events(self.ws)
        self.assertEqual([e["sep"] for e in leidos], list(SEPARADORES))
        self.assertEqual(leidos[0]["cmd"], "x y")

    def test_un_diario_realmente_roto_sigue_siendo_ROTA(self):
        ev.append_event(self.ws, {"kind": "a", "cmd": "x y"})
        with ev.ledger_path(self.ws).open("ab") as fh:
            fh.write(b'{"kind": "b", "h": "x"\n')
        self.assertEqual(ev.verificar_cadena(self.ws)["estado"], ev.ROTA)


if __name__ == "__main__":
    unittest.main()
