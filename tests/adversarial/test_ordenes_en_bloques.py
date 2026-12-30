# -*- coding: utf-8 -*-
"""Una orden dentro de un bloque del shell es la misma orden.

Medido el 2026-12-30 con el motor 7b19ab1: `for i in 1; do git push --force; done` salía ALLOW y
`git push --force` salía DENY. Las dos mitades van juntas: cerrar el hueco sin empezar a frenar
bloques inocuos.
"""

from __future__ import annotations

import unittest

from core.policy import ALLOW, ASK, DENY, Policy, decide_command
from tests.fixtures import Workspace

BLOQUES = [
    "for i in 1 2; do {}; done", "for i in 1\ndo\n  {}\ndone", "while read x; do {}; done < l",
    "until false; do {}; done", "if true; then {}; fi", "if false; then ls; else {}; fi",
    "if false; then ls; elif {}; then ls; fi", "if {}; then ls; fi", "({})", "( {} )", "((ls); {})",
    "(cd a && {})", "{{ {}; }}", "! {}", "f() {{ {}; }}; f", "function f {{ {}; }}; f", "f() ( {} )",
    "case $x in a) {} ;; esac", "case $x in a|b) {};; *) ls;; esac",
    "for i in 1; do if true; then ({}); fi; done", "time {{ {}; }}", "x=$(if true; then {}; fi)",
    "sh -c 'for i in 1; do {}; done'", "ls | while read x; do {}; done",
]


class TestOrdenesEnBloques(unittest.TestCase):
    def setUp(self):
        self.p = Policy.default()

    def _decide(self, orden):
        with Workspace("bloques") as ws:
            return decide_command(self.p, orden, ws.root)

    def test_el_bloque_no_cambia_la_decision(self):
        for orden, esperado in (("git push --force", DENY), ("rm -rf x", DENY),
                                ("git reset --hard", DENY), ("git push origin x", ASK)):
            self.assertEqual(esperado, self._decide(orden).outcome, orden)
            for bloque in BLOQUES:
                with self.subTest(orden=orden, bloque=bloque):
                    self.assertEqual(esperado, self._decide(bloque.format(orden)).outcome)

    def test_un_bloque_inocuo_sigue_pasando(self):
        for orden in ("for f in *.md; do wc -l $f; done", "(cd a && ls)", "f() { ls; }; f",
                      "if [ -f x ]; then cat x; fi", "case $x in rm) ls ;; esac",
                      "for w in git push --force; do echo $w; done", "echo '(git push --force)'",
                      'echo "if x; then rm -rf y; fi"', "grep -E '(rm -rf|git push)' a.txt",
                      "python3 -c 'print((1))'", "a=(git push); echo ok"):
            with self.subTest(orden=orden):
                self.assertEqual(ALLOW, self._decide(orden).outcome)

    def test_la_escritura_dentro_de_un_bloque_tambien_se_ve(self):
        suelta = self._decide("cp a .harness/policy.json")
        self.assertNotEqual(ALLOW, suelta.outcome)
        for bloque in BLOQUES:
            with self.subTest(bloque=bloque):
                self.assertEqual(suelta.outcome,
                                 self._decide(bloque.format("cp a .harness/policy.json")).outcome)

    def test_las_rutas_relativas_cuelgan_de_la_carpeta_de_la_sesion(self):
        with Workspace("cwd") as ws:
            repo = ws.root / "ai" / "repo"
            repo.mkdir(parents=True)

            def desde(cwd, orden):
                return decide_command(self.p, orden, ws.root, cwd=str(cwd)).outcome
            self.assertEqual(DENY, desde(ws.root, "echo x > .harness/a"))
            self.assertEqual(DENY, desde(repo, "echo x > ../../.harness/a"))
            self.assertEqual(DENY, desde(repo, f"echo x > {ws.root}/.harness/a"))
            self.assertEqual(DENY, desde(ws.root, "echo x > evidence/a"))
            self.assertEqual(ALLOW, desde(repo, "echo x > evidence/a"))
            self.assertEqual(DENY, desde(repo, "echo x > ../../evidence/a"))
            self.assertEqual(DENY, desde(repo, "echo x > ../../../fuera"))
            self.assertEqual(ASK, desde(repo, "cat .env"))


if __name__ == "__main__":
    unittest.main()
