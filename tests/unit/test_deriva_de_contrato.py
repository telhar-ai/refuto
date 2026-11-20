# -*- coding: utf-8 -*-
"""¿El runtime instalado es el contra el que se MIDIÓ el contrato de admisión? (R-05, límite)

R-05 dejó `schema_version` en cada forma de `_SHAPES`. Sin comparación, el dato hacía la deriva
atribuible pero no detectable. Esto la detecta en `refuto doctor`: misma versión
`mayor.menor` = sin deriva; distinta = aviso con el paso para volver a medir. No es un fallo: la
carga puede no haber cambiado, y para eso están `escritura-sin-ruta` y `orden-sin-comando`,
que la retienen en ASK si sí cambió.
"""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import core.guard as G
from core.probe import ProbeReport


class TestDerivaDeContrato(unittest.TestCase):
    def test_cada_forma_declara_una_version_medida_legible(self):
        for runtime in G._SHAPES:                                       # noqa: SLF001
            with self.subTest(runtime=runtime):
                self.assertRegex(G.version_medida(runtime) or "", r"^\d+\.\d+")

    def test_misma_menor_no_es_deriva(self):
        medida = G.version_medida("kiro")
        mayor, menor = medida.split(".")[:2]
        self.assertIsNone(G.deriva_de_contrato("kiro", f"{mayor}.{menor}.99"))
        self.assertIsNone(G.deriva_de_contrato("kiro", f"kiro-cli {mayor}.{menor}.0"))

    def test_otra_menor_o_mayor_es_deriva(self):
        medida = G.version_medida("kiro")
        mayor, menor = (int(x) for x in medida.split(".")[:2])
        for instalada in (f"{mayor}.{menor + 1}.0", f"{mayor + 1}.0.0", f"{mayor}.{max(menor - 1, 0)}.0"
                          if menor else f"{mayor - 1}.9.0"):
            with self.subTest(instalada=instalada):
                d = G.deriva_de_contrato("kiro", instalada)
                self.assertIsNotNone(d)
                self.assertEqual((d["runtime"], d["medida"]), ("kiro", medida))
                self.assertIn("--runtime kiro", d["como_remedir"])

    def test_sin_version_o_runtime_desconocido_no_se_afirma_nada(self):
        self.assertIsNone(G.deriva_de_contrato("kiro", ""))
        self.assertIsNone(G.deriva_de_contrato("kiro", "desconocida"))
        self.assertIsNone(G.deriva_de_contrato("no-existe", "1.0.0"))

    def test_doctor_la_informa_en_json_y_en_next(self):
        import refuto
        medida = G.version_medida("kiro")
        mayor = int(medida.split(".")[0])
        falso = [ProbeReport(agent="kiro", level="FUNCTIONAL", version=f"{mayor + 1}.0.0")]
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("core.probe.probe_all", return_value=falso), \
             redirect_stdout(out), redirect_stderr(err):
            try:
                refuto.main(["doctor", "--json"])
            except SystemExit:
                pass
        doc = json.loads(out.getvalue()[out.getvalue().index("{"):])
        contratos = doc["payload"]["contratos"]
        self.assertTrue(any(c["runtime"] == "kiro" and c["deriva"] for c in contratos), contratos)
        self.assertTrue(any("contrato" in n["why"] and "kiro" in n["why"] for n in doc["next"]))


if __name__ == "__main__":
    unittest.main()
