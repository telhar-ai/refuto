"""Verification artifacts use the existing typed identity without replacing prior data."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import tempfile
import unittest

from core.protocol import RefutoProtocolServer


class TestProtocolRunIdentity(unittest.TestCase):
    def request(self, workspace, number):
        server = RefutoProtocolServer(workspace)
        request = {"jsonrpc": "2.0", "id": number, "method": "refuto.verify_claim",
                   "params": {"claim": {"claim_id": f"clm_identity_{number}",
                                        "property": "roles.validity"}, "gate": "G-ROLES"}}
        response = json.loads(server.handle_request_text(json.dumps(request)))
        self.assertNotIn("error", response)
        self.assertEqual("PASS", response["result"]["capsule"]["status"])
        return response

    def verification_files(self, workspace):
        directory = workspace / ".harness" / "evidence"
        return sorted(p for p in directory.glob("*.json")
                      if re.fullmatch(r"ver_[0-9a-f]{16}\.json", p.name))

    def test_serial_claims_preserve_prior_artifact_and_use_verification_ids(self):
        with tempfile.TemporaryDirectory(prefix="protocol-identity-") as directory:
            workspace = Path(directory)
            evidence = workspace / ".harness" / "evidence"
            evidence.mkdir(parents=True)
            prior = evidence / ".json"
            prior.write_bytes(b"prior fixture: must remain unchanged\n")
            before = hashlib.sha256(prior.read_bytes()).hexdigest()
            self.request(workspace, 1)
            self.request(workspace, 2)
            self.assertEqual(before, hashlib.sha256(prior.read_bytes()).hexdigest())
            files = self.verification_files(workspace)
            self.assertEqual(2, len(files))
            self.assertEqual(2, len({json.loads(p.read_text())["run_id"] for p in files}))

    def test_concurrent_claims_have_distinct_artifacts_and_ledger_ids(self):
        with tempfile.TemporaryDirectory(prefix="protocol-concurrent-") as directory:
            workspace = Path(directory)
            with ThreadPoolExecutor(max_workers=2) as pool:
                responses = list(pool.map(lambda n: self.request(workspace, n), (1, 2)))
            self.assertEqual(2, len(responses))
            files = self.verification_files(workspace)
            self.assertEqual(2, len(files))
            ids = {json.loads(p.read_text())["run_id"] for p in files}
            self.assertEqual(2, len(ids))
            ledger = workspace / ".harness" / "evidence" / "ledger.jsonl"
            ledger_ids = {json.loads(line).get("run_id") for line in ledger.read_text().splitlines()}
            self.assertTrue(ids <= ledger_ids)
            self.assertNotIn("", ids)
