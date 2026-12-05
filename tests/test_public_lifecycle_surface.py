"""The public form exposes only supported lifecycle choices."""
import unittest
from pathlib import Path
import workflow_graph

class PublicLifecycleSurface(unittest.TestCase):
    def test_form_and_fixed_internal_settings(self):
        path = Path(__file__).resolve().parents[1] / '.github/workflows/sandbox-kit-orchestrator.yml'
        workflow = workflow_graph.load(path)
        inputs = workflow['on']['workflow_dispatch']['inputs']
        self.assertEqual(set(inputs), {'operation', 'profile', 'confirm'})
        self.assertEqual(inputs['profile']['options'], ['rdi-reference', 'hackathon-small'])
        self.assertEqual(inputs['operation']['options'], ['deploy', 'status', 'verify', 'pause', 'resume', 'publish-public-entry', 'unpublish-public-entry', 'destroy'])
        text = path.read_text()
        for name in ('chain_id', 'lifecycle_scope', 'diagnostic'):
            self.assertNotIn('inputs.' + name, text)
        self.assertIn("KIT_LIFECYCLE_SCOPE: ${{ 'rehearsal-and-teardown' }}", text)
        self.assertIn("KIT_DIAGNOSTIC: ${{ 'none' }}", text)

if __name__ == '__main__':
    unittest.main()
