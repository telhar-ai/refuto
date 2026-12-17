"""El documento estático no congela lo que caduca.

Medido el 2026-12-17 en telhar: `.harness/CONTEXTO.md` (escrito el 31-oct por `refuto install`)
anunciaba como «vigentes» 5 concesiones de privilegio caducadas entre el 04 y el 30-nov. El
filtro del informe de sesión era correcto; lo que caducaba era el documento, que nadie
regenera. Un agente lo lee de arriba abajo y se cree autoridad que no tiene.
"""

from __future__ import annotations

import platform
import unittest

from tests.fixtures import Workspace

VIGENTE = {
    "id": "concesion-vigente",
    "roles": ["*"],
    "hosts": [platform.node()],
    "runtimes": ["*"],
    "commands": ["sudo grep *"],
    "lifts": ["deny"],
    "effects": "read-only",
    "human_approval": "once-per-grant",
    "expires": "2099-01-01",
    "evidence": "prueba",
}


class TestContextoSinCaducables(unittest.TestCase):

    def test_el_informe_de_sesion_si_lista_la_vigente(self):
        from core.session import build_brief
        with Workspace("ctx-dinamico") as ws:
            ws.policy(privilege_grants=[VIGENTE])
            texto = build_brief(ws.root, runtime="claude")[0]
            self.assertIn("`concesion-vigente`", texto)

    def test_el_documento_estatico_no_lista_ninguna_y_remite_al_informe(self):
        from core.context_files import build_context
        with Workspace("ctx-estatico") as ws:
            ws.policy(privilege_grants=[VIGENTE])
            texto = build_context(ws.root)
            self.assertNotIn("`concesion-vigente`", texto,
                             "una concesión con fecha de caducidad quedó congelada en el documento")
            self.assertNotIn("vigentes para ti", texto)
            self.assertIn("no se listan en este documento", texto)


if __name__ == "__main__":
    unittest.main()
