from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from core.trace import TraceGraph, _index_line, _iter_files, build
from gates.base import run_gate
from gates.g_trace import run


class TemplatesAndReads(unittest.TestCase):
    def test_family_is_preserved_without_inventing_requirement(self):
        graph=TraceGraph()
        _index_line(graph,'Identifiers REQ-2## form a family.','requirement','requirements.md',10,'example')
        self.assertEqual(graph.requirements,set())
        self.assertEqual(graph.to_dict()['template_identifiers'][0]['identifier'],'REQ-2##')
        self.assertEqual(graph.template_identifiers[0]['category'],'EXAMPLE')

    def test_real_ids_and_document_fragments_are_still_requirements(self):
        graph=TraceGraph()
        _index_line(graph,'REQ-2 REQ-201 REQ-001#section','requirement','requirements.md',1)
        self.assertEqual(graph.requirements,{'REQ-2','REQ-201','REQ-001'})

    def tree(self,root):
        (root/'requirements.md').write_text('REQ-001 identity\n')
        (root/'tests').mkdir()
        (root/'tests/test_identity.py').write_text('# REQ-001\nassert True\n')

    def test_unknown_real_reference_still_fails(self):
        with tempfile.TemporaryDirectory() as raw:
            root=Path(raw);self.tree(root)
            (root/'code.py').write_text('# REQ-999\n')
            self.assertEqual(build(root).phantom_citations(),['REQ-999'])
            self.assertEqual(run(SimpleNamespace(workspace=root)).status,'FAIL')

    def test_replacing_required_reference_with_family_does_not_cover_it(self):
        with tempfile.TemporaryDirectory() as raw:
            root=Path(raw);self.tree(root)
            (root/'tests/test_identity.py').write_text('# REQ-001##\n')
            self.assertEqual(build(root).untested_requirements(),['REQ-001'])
            self.assertEqual(run(SimpleNamespace(workspace=root)).status,'FAIL')

    def unreadable(self,root):
        self.tree(root);bad=root/'unknown.py';bad.write_text('# REQ-999\n')
        original=Path.read_text
        def read(path,*args,**kwargs):
            if path==bad:raise PermissionError('synthetic unreadable source')
            return original(path,*args,**kwargs)
        return patch.object(Path,'read_text',read)

    def test_build_does_not_silently_drop_unreadable_code(self):
        with tempfile.TemporaryDirectory() as raw:
            root=Path(raw)
            with self.unreadable(root),self.assertRaises(PermissionError):build(root)

    def test_gate_runner_cannot_pass_with_unreadable_source(self):
        with tempfile.TemporaryDirectory() as raw:
            root=Path(raw)
            with self.unreadable(root):
                result=run_gate('G-TRACE',SimpleNamespace(workspace=root))
            self.assertNotEqual(result.status,'PASS')
            self.assertTrue(result.blocks)

    def test_single_hash_is_not_a_family_exemption(self):
        graph=TraceGraph()
        _index_line(graph,'REQ-999#section','code','code.py',1)
        self.assertEqual(graph.phantom_citations(),['REQ-999'])

    def test_malformed_family_suffix_does_not_invent_a_prefix_or_silently_pass(self):
        graph=TraceGraph()
        _index_line(graph,'REQ-2##tail','requirement','requirements.md',1)
        self.assertFalse(graph.requirements)
        self.assertEqual(graph.malformed_identifiers[0]['identifier'],'REQ-2##tail')

    def test_unreadable_directory_does_not_silently_shrink_the_universe(self):
        def walk(root,**kwargs):
            kwargs['onerror'](PermissionError('synthetic inaccessible directory'))
        with patch('os.walk',side_effect=walk),self.assertRaises(PermissionError):
            list(_iter_files(Path('/fixture')))

if __name__=='__main__':unittest.main()
