"""Regresiones de clasificación nativa y mapas públicos de informes."""
import tempfile
import unittest
import json
from pathlib import Path

from core.antigravity import hechos
from core.digest import classify
from core.guard import evaluate, digest_entrada, _emit_event
from core.policy import Policy
from tests.fixtures import AKIA_SINTETICA


class LecturasNativas(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Path(self.tmp.name)
        self.policy = Policy.default()

    def decidir(self, args, nombre="read_file"):
        _, facts = hechos({"toolCall": {"name": nombre, "args": args},
                           "workspacePaths": [str(self.ws)]})
        self.assertEqual(len(facts), 1)
        return evaluate(self.policy, self.ws, facts[0])[0]

    def test_esquema_publico_es_lectura(self):
        for ruta in ("contracts/openapi/mneme/openapi.yaml",
                     ".gemini/antigravity/mcp/server/schema.json"):
            with self.subTest(ruta=ruta):
                d = self.decidir({"file_path": str(self.ws / ruta)})
                self.assertEqual(d.outcome, "allow")

    def test_credenciales_y_aliases_no_se_eximen(self):
        for ruta in (".env", "credentials", "private.key"):
            with self.subTest(ruta=ruta):
                self.assertEqual(self.decidir({"file_path": ruta}).outcome, "ask")
        (self.ws / ".env").write_text("", encoding="utf-8")
        (self.ws / "publico.txt").symlink_to(self.ws / ".env")
        self.assertEqual(self.decidir({"path": "publico.txt"}).outcome, "ask")

    def test_forma_desconocida_no_aprueba(self):
        for args in ({}, {"file_path": []}, [], {"file_path": " "}):
            with self.subTest(args=args):
                self.assertEqual(self.decidir(args).outcome, "ask")

    def test_escritura_protegida_sigue_denegada(self):
        d = self.decidir({"file_path": str(self.ws / ".harness/policy.json")},
                         nombre="write_file")
        self.assertEqual(d.outcome, "deny")

    def test_lectura_externa_publica_y_restriccion_del_rol(self):
        with tempfile.TemporaryDirectory() as otro:
            ruta = Path(otro) / ".gemini/antigravity/mcp/schema.json"
            self.assertEqual(self.decidir({"file_path": str(ruta)}).outcome, "allow")
        _, facts = hechos({"toolCall": {"name": "read_file",
                                        "args": {"file_path": ".env"}},
                           "workspacePaths": [str(self.ws)]})
        facts[0]["role"] = "backend-engineer"
        d = evaluate(self.policy, self.ws, facts[0])[0]
        self.assertEqual(d.outcome, "deny")
        self.assertIn("no_secret_access", d.rule)

    def test_recibo_distingue_rutas_sin_contenido(self):
        facts = []
        for ruta in ("schema-a.json", "schema-b.json"):
            _, normalizados = hechos({"toolCall": {"name": "read_file",
                                                  "args": {"file_path": ruta}},
                                     "workspacePaths": [str(self.ws)]})
            facts.append(normalizados[0])
        self.assertNotEqual(digest_entrada(facts[0]), digest_entrada(facts[1]))
        d, kind = evaluate(self.policy, self.ws, facts[0])
        self.assertEqual(_emit_event(self.ws, facts[0], d, kind), "")
        diario = self.ws / ".harness/evidence/ledger.jsonl"
        evento = json.loads(diario.read_text(encoding="utf-8").splitlines()[-1])
        self.assertIn("schema-a.json", str(evento))


class MapasDeInformes(unittest.TestCase):
    def mapa(self, ruta="gitleaks.json"):
        return ",".join(slot + "=" + formato + ":" + archivo for slot, formato, archivo in (
            ("sast", "semgrep", "sast.json"),
            ("secrets", "gitleaks", ruta),
            ("dependencies", "trivy", "deps.json")))

    def test_contrato_publico_completo(self):
        for formato in ("SECURITY_GATE_REPORTS: '{}'",
                        '+  SECURITY_GATE_REPORTS: "{}"',
                        '"SECURITY_GATE_REPORTS": "{}"',
                        "SECURITY_GATE_REPORTS={}"):
            with self.subTest(formato=formato):
                self.assertEqual(classify(formato.format(self.mapa())), ([], []))

    def test_no_exime_fuera_del_mapa_o_mapa_ambiguo(self):
        for texto in ("otra_clave: '" + self.mapa() + "'",
                      "SECURITY_GATE_REPORTS: '" + self.mapa("../gitleaks.json") + "'",
                      "SECURITY_GATE_REPORTS: '" + self.mapa() + ",unknown=trivy:x.json'",
                      "SECURITY_GATE_REPORTS: '" + self.mapa() + "'\npassword='unvalor123'"):
            with self.subTest(texto=texto):
                self.assertTrue(classify(texto)[1])

    def test_formas_emitidas_se_detectan_dentro_y_fuera(self):
        for texto in ("SECURITY_GATE_REPORTS: '" + self.mapa(AKIA_SINTETICA + ".json") + "'",
                      "SECURITY_GATE_REPORTS: '" + self.mapa() + "'\n" + AKIA_SINTETICA):
            self.assertIn("AWS_AKID", classify(texto)[0])
