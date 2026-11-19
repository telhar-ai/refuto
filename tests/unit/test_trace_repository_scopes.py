from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from core.trace import answer, build, commits_for
from gates.g_trace import run


class RepositoryScopes(unittest.TestCase):
    def tree(self, root, name, *, tested, worktree=False, rid='REQ-001'):
        path = root / name
        path.mkdir()
        if worktree:
            (path / '.git').write_text('gitdir: /fixture/common/worktree\n')
        else:
            (path / '.git').mkdir()
        (path / 'requirements.md').write_text(rid + ' identity\n')
        if tested:
            (path / 'tests').mkdir()
            (path / 'tests/test_identity.py').write_text('# ' + rid + '\nassert True\n')
        return path

    def test_same_id_in_another_repository_does_not_supply_test_coverage(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.tree(root, 'one', tested=True)
            self.tree(root, 'two', tested=False)
            graph = build(root)
            self.assertEqual(graph.requirements, {'one::REQ-001', 'two::REQ-001'})
            self.assertEqual(graph.untested_requirements(), ['two::REQ-001'])
            self.assertEqual(run(SimpleNamespace(workspace=root)).status, 'FAIL')

    def test_both_repositories_with_own_tests_pass_without_collapsing_universe(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.tree(root, 'one', tested=True)
            self.tree(root, 'two', tested=True)
            self.assertEqual(len(build(root).requirements), 2)
            self.assertEqual(run(SimpleNamespace(workspace=root)).status, 'PASS')

    def test_worktree_does_not_borrow_coverage_from_another_branch(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.tree(root, 'primary', tested=True)
            self.tree(root, 'worktree', tested=False, worktree=True)
            self.assertEqual(build(root).untested_requirements(), ['worktree::REQ-001'])

    def test_single_repository_keeps_existing_local_id_and_unknown_reference_fails(self):
        with tempfile.TemporaryDirectory() as d:
            path = self.tree(Path(d), 'local', tested=True)
            self.assertEqual(build(path).requirements, {'REQ-001'})
            (path / 'tests/test_unknown.py').write_text('# REQ-999\n')
            self.assertEqual(build(path).phantom_citations(), ['REQ-999'])

    def test_unqualified_answer_reports_candidates_and_cannot_search_outside_workspace(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.tree(root, 'one', tested=True)
            self.tree(root, 'two', tested=True)
            result = answer(root, 'REQ-001')
            self.assertFalse(result['exists'])
            self.assertEqual(result['scoped_candidates'], ['one::REQ-001', 'two::REQ-001'])
            self.assertEqual(commits_for(root, '../outside::REQ-001'), [])
