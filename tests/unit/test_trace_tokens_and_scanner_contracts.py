from pathlib import Path
from types import SimpleNamespace
import json
import tempfile
import unittest
from unittest.mock import patch

from core.trace import build
from gates.g_trace import run
from gates.g_security import _run_json


class TraceTokens(unittest.TestCase):
    def fixture(self, root, test_text):
        (root / "requirements.md").write_text("REQ-001 identity\n")
        (root / "tests").mkdir()
        (root / "tests/check.py").write_text(test_text)

    def test_qualified_audit_value_is_retained_without_inventing_year_requirement(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); self.fixture(root, "# REQ-001\n")
            (root / "migration.sql").write_text("-- actor: audit-request:REQ-2026-001\n")
            graph = build(root)
            self.assertEqual(graph.requirements, {"REQ-001"})
            self.assertEqual(graph.phantom_citations(), [])
            self.assertEqual(graph.to_dict()["qualified_identifiers"][0]["identifier"],
                             "audit-request:REQ-2026-001")
            self.assertEqual(run(SimpleNamespace(workspace=root)).status, "PASS")

    def test_qualified_canonical_unknown_reference_still_fails(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); self.fixture(root, "# REQ-001\n# reference:REQ-099\n")
            self.assertEqual(run(SimpleNamespace(workspace=root)).status, "FAIL")

    def test_unqualified_noncanonical_reference_fails_without_truncation(self):
        for token in ("REQ-2026-001", "REQ-12345"):
            with self.subTest(token=token), tempfile.TemporaryDirectory() as d:
                root = Path(d); self.fixture(root, "# REQ-001\n# " + token)
                result = run(SimpleNamespace(workspace=root))
                self.assertEqual(result.status, "FAIL")
                self.assertTrue(any(token in f.as_text() for f in result.findings))

    def test_removing_required_reference_still_fails(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); self.fixture(root, "assert True\n")
            self.assertEqual(run(SimpleNamespace(workspace=root)).status, "FAIL")

    def test_textual_reference_is_not_behavioral_assurance(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); self.fixture(root, "# REQ-001\nassert False\n")
            self.assertEqual(run(SimpleNamespace(workspace=root)).status, "PASS")
            self.assertIn("behavior is not evaluated", build(root).to_dict()["assurance"])

    def test_stories_and_valid_prose_references_keep_existing_semantics(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); self.fixture(root, "# REQ-001-based; RF-002; HU-003\n")
            (root / "requirements.md").write_text("REQ-001\nRF-002\nHU-003\n")
            self.assertEqual(run(SimpleNamespace(workspace=root)).status, "PASS")


class ScannerContracts(unittest.TestCase):
    def call(self, tool, code, data=None, stdout=None):
        output = json.dumps(data) if stdout is None else stdout
        with patch("gates.g_security.subprocess.run", return_value=SimpleNamespace(
                returncode=code, stdout=output, stderr="fixture failure")):
            return _run_json([tool])

    def test_unexpected_exit_with_valid_json_is_rejected(self):
        for tool in ("gitleaks", "syft", "trivy"):
            for code in (1, 2, 42, -9):
                self.assertFalse(self.call(tool, code, [])['ok'])

    def test_gitleaks_findings_exit_is_preserved(self):
        # Forma real de gitleaks: `ec19dc4` exige también StartLine entero positivo.
        report = [{"RuleID": "fixture-rule", "File": "fixture.txt", "StartLine": 1}]
        self.assertTrue(self.call("gitleaks", 1, report)['ok'])
        self.assertTrue(self.call("gitleaks", 0, [])['ok'])
        self.assertFalse(self.call("gitleaks", 1, [{"error": "not a finding"}])['ok'])

    def test_truncated_empty_and_incomplete_output_are_rejected(self):
        for tool in ("gitleaks", "syft", "trivy"):
            for output in ('', '{', '{}', 'null'):
                self.assertFalse(self.call(tool, 0, stdout=output)['ok'])

    def test_known_inventory_and_vulnerability_schemas(self):
        # Esquemas tal como los exige `_valid_tool_report` (ec19dc4): syft JSON schema 16 y
        # trivy SchemaVersion 2.
        self.assertTrue(self.call("syft", 0, {"schema": {"version": "16.0.0"}, "artifacts": [], "source": {"id": "fixture", "type": "directory"}, "descriptor": {"name": "syft", "version": "fixture"}})['ok'])
        self.assertTrue(self.call("trivy", 0, {"SchemaVersion": 2, "ArtifactName": ".", "ArtifactType": "filesystem", "CreatedAt": "2026-01-01T00:00:00Z", "Results": []})['ok'])
        # Trivy omite `Results` si no había nada que analizar; `null` no es lo mismo que ausente.
        vacio = {"SchemaVersion": 2, "ArtifactName": ".", "ArtifactType": "filesystem"}
        self.assertTrue(self.call("trivy", 0, vacio)['ok'])
        self.assertFalse(self.call("trivy", 1, vacio)['ok'])
        self.assertFalse(self.call("trivy", 0, {**vacio, "Results": None})['ok'])
        # Un secreto de Trivy sin RuleID no se puede citar: el informe no vale como evidencia.
        self.assertFalse(self.call("trivy", 0, {"SchemaVersion": 2, "ArtifactName": ".", "ArtifactType": "filesystem", "Results": [{"Target": "x", "Secrets": [{"StartLine": 1}]}]})['ok'])

        # Secret findings in a successful Trivy report must not disappear merely
        # because this consumer originally iterated only Vulnerabilities.
        from gates.g_security import run as security_run
        report = {"Results": [{"Target": "fixture.txt", "Secrets": [{"RuleID": "fixture-secret", "StartLine": 1}]}]}
        with tempfile.TemporaryDirectory() as directory:
            with patch("gates.g_security._scan_secrets", return_value=(1, 0, [])), \
                 patch("gates.g_security.shutil.which", return_value="fixture-tool"), \
                 patch("gates.g_security._run_json", side_effect=[
                     {"ok": True, "data": [], "error": ""},
                     {"ok": True, "data": {"artifacts": []}, "error": ""},
                     {"ok": True, "data": report, "error": ""}]):
                result = security_run(SimpleNamespace(workspace=Path(directory)))
            self.assertEqual(result.status, "FAIL")
            self.assertTrue(any("fixture-secret" in f.as_text() for f in result.findings))

    def test_nested_partial_reports_are_rejected(self):
        for results in ({}, [None], [{"Target": ".", "Vulnerabilities": [{"Severity": "HIGH"}]}]):
            report = {"SchemaVersion": 2, "ArtifactName": ".", "ArtifactType": "filesystem", "CreatedAt": "2026-01-01T00:00:00Z", "Results": results}
            self.assertFalse(self.call("trivy", 0, report)["ok"])
        self.assertFalse(self.call("syft", 0, {"artifacts": [], "source": {}, "descriptor": {}})["ok"])
