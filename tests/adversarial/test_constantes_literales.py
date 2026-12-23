# -*- coding: utf-8 -*-
"""Una variable asignada con un literal en la MISMA orden tiene un valor conocido.

El defecto que estas pruebas fijan, medido el 2026-12-23
--------------------------------------------------------
`D=/tmp/x; echo hola > $D/f` salía `destino-sin-resolver` → `ask`, y `B=/ruta/refuto.py;
python3 $B` salía `programa-sin-resolver` → `ask`, aunque el valor esté escrito en la orden. En
un diario real (2026-08-30 → 2026-12-23) esas dos reglas sumaban 5613 consultas a una persona
en más de 200 sesiones; 3592 (64 %) tenían su variable asignada así. Una consulta que se
responde siempre igual enseña a aprobar sin leer, y entonces la consulta deja de proteger.

La propagación es SÓLIDA o no se hace. Sólo se sustituye una variable si se asigna UNA vez, con
un literal de forma de ruta, en una sentencia incondicional y antes de su primer uso, y si la
orden no contiene nada que pueda cambiarla por otro camino (`eval`, `source`, `read`, …). Las
pruebas negativas valen tanto como las positivas: cada una es una forma de que el valor real
no sea el escrito.
"""

from __future__ import annotations

import unittest
from pathlib import Path

from core.effects import efectos, sustituir_constantes
from core.policy import ALLOW, ASK, DENY, Policy, decide_command

RAIZ = Path(__file__).resolve().parents[2]


class TestSeSustituye(unittest.TestCase):
    CASOS = (
        ("D=/tmp/x; echo hola > $D/f", "/tmp/x/f"),
        ("D=/tmp/x && echo hola > ${D}/f", "/tmp/x/f"),
        ('D="/tmp/x"; echo hola > "$D/f"', "/tmp/x/f"),
        ("D='/tmp/x'\necho hola > $D/f", "/tmp/x/f"),
        ("export D=/tmp/x; echo hola > $D/f", "/tmp/x/f"),
        ("cd /tmp; D=out; echo hola > $D/f", "out/f"),
    )

    def test_el_destino_se_resuelve(self):
        for orden, destino in self.CASOS:
            with self.subTest(orden=orden):
                ef = efectos(orden)
                self.assertIn(destino, ef.escrituras)
                self.assertFalse(ef.sin_resolver)

    def test_el_programa_se_resuelve(self):
        orden = sustituir_constantes("B=/opt/x/refuto.py; python3 $B status")
        self.assertIn("python3 /opt/x/refuto.py status", orden)

    def test_las_comillas_simples_no_se_tocan(self):
        """`'$D'` no es expansión: el shell lo deja tal cual, y aquí también."""
        self.assertEqual("D=/a; echo '$D'", sustituir_constantes("D=/a; echo '$D'"))

    def test_el_escape_no_se_toca(self):
        self.assertEqual("D=/a; echo \\$D", sustituir_constantes("D=/a; echo \\$D"))


class TestNoSeSustituye(unittest.TestCase):
    """Cada caso es una forma de que el valor en tiempo de ejecución no sea el escrito."""

    CASOS = (
        ("dos asignaciones", "D=/a; D=/b; echo x > $D/f"),
        ("condicional", "test -d /a || D=/a; echo x > $D/f"),
        ("tras &&", "cd /a && D=/a; echo x > $D/f"),
        ("sustitución de orden", "D=$(mktemp -d); echo x > $D/f"),
        ("otra variable", "D=$HOME/x; echo x > $D/f"),
        ("prefijo de orden", "D=/a env; echo x > $D/f"),
        ("en una tubería", "D=/a | cat; echo x > $D/f"),
        ("en subshell", "(D=/a); echo x > $D/f"),
        ("uso antes de asignar", "echo x > $D/f; D=/a"),
        ("eval", "D=/a; eval D=/b; echo x > $D/f"),
        ("source", "D=/a; source ./env.sh; echo x > $D/f"),
        ("punto", "D=/a; . ./env.sh; echo x > $D/f"),
        ("read", "D=/a; read D; echo x > $D/f"),
        ("bucle", "D=/a; for D in /b /c; do echo x > $D/f; done"),
        ("acumulación", "D=/a; D+=/b; echo x > $D/f"),
        ("tilde", "D=~/a; echo x > $D/f"),
        ("con espacios", 'D="/a b"; echo x > $D/f'),
        ("dentro de un if", "if true; then D=/a; fi; echo x > $D/f"),
        ("IFS", "IFS=/; D=/a; echo x > $D/f"),
        ("unset", "D=/a; unset D; echo x > $D/f"),
    )

    def test_sigue_sin_resolver(self):
        for nombre, orden in self.CASOS:
            with self.subTest(caso=nombre):
                ef = efectos(orden)
                self.assertFalse(any(e.endswith("/f") and "$" not in e for e in ef.escrituras),
                                 f"se afirmó un destino que la ejecución podría no tener: "
                                 f"{sorted(ef.escrituras)}")


class TestLaPoliticaReal(unittest.TestCase):
    def setUp(self):
        self.policy = Policy.default()

    def test_una_variable_literal_dentro_del_espacio_no_pregunta(self):
        d = decide_command(self.policy, "D=build; mkdir -p $D && echo x > $D/f", RAIZ)
        self.assertEqual(ALLOW, d.outcome, d.reason)

    def test_el_juez_por_variable_se_sigue_rechazando(self):
        """Resolver no puede abrir: si el destino resuelto está protegido, se rechaza."""
        d = decide_command(self.policy, "D=gates; echo x > $D/base.py", RAIZ)
        self.assertEqual(DENY, d.outcome, d.reason)

    def test_un_rechazo_escondido_tras_una_variable_se_ve(self):
        """`C=rm; $C -rf /` es `rm -rf /`. Antes no casaba `rm -rf:*`."""
        d = decide_command(self.policy, "C=rm; $C -rf /", RAIZ)
        self.assertEqual(DENY, d.outcome, d.reason)

    def test_un_programa_por_variable_literal_no_pregunta(self):
        d = decide_command(self.policy, "B=./refuto.py; python3 $B status", RAIZ)
        self.assertNotEqual("programa-sin-resolver", d.rule, d.reason)

    def test_un_patron_de_rechazo_tras_una_variable_se_aplica(self):
        """`G=git; $G push --force` es `git push --force`: el patrón tiene que casar."""
        d = decide_command(self.policy, "G=git; $G push --force origin main", RAIZ)
        self.assertEqual(DENY, d.outcome, d.reason)

    def test_sin_literal_se_sigue_preguntando(self):
        d = decide_command(self.policy, "D=$(mktemp -d); echo x > $D/f", RAIZ)
        self.assertEqual(ASK, d.outcome, d.reason)


if __name__ == "__main__":
    unittest.main()
