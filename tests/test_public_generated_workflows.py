"""In-memory validation for opt-in workflows which the public repository does not ship."""
import contextlib
import io
from pathlib import Path
import sys
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
import dev_workflow_build as build


class PublicGeneratedGraphs(unittest.TestCase):
    def setUp(self):
        self.built = build.build_all()

    def test_current_generated_graphs_pass_without_writing(self):
        with mock.patch.object(Path, 'write_text', side_effect=AssertionError('must not write')), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(build.main(['--check-public-graphs']), 0)

    def test_absent_generated_workflow_fails(self):
        self.built.pop(build.SETUP)
        with self.assertRaisesRegex(ValueError, 'workflow set'):
            build.check_public_graphs(self.built)

    def test_missing_dependency_fails(self):
        self.built[build.SETTLE] = '\njobs:\n  only:\n    needs: [missing]\n    runs-on: ubuntu-24.04\n'
        with self.assertRaisesRegex(ValueError, 'missing'):
            build.check_public_graphs(self.built)

    def test_needs_expression_without_dependency_fails(self):
        self.built[build.SETTLE] = "\njobs:\n  a:\n    runs-on: ubuntu-24.04\n  b:\n    if: ${{ needs.a.result == 'success' }}\n    runs-on: ubuntu-24.04\n"
        with self.assertRaisesRegex(ValueError, 'without needing'):
            build.check_public_graphs(self.built)

    def test_cycle_fails(self):
        self.built[build.SETTLE] = '\njobs:\n  a:\n    needs: [b]\n    runs-on: ubuntu-24.04\n  b:\n    needs: [a]\n    runs-on: ubuntu-24.04\n'
        with self.assertRaisesRegex(ValueError, 'cycle'):
            build.check_public_graphs(self.built)

    def test_duplicate_job_fails(self):
        self.built[build.SETTLE] = '\njobs:\n  a:\n    runs-on: ubuntu-24.04\n  a:\n    runs-on: ubuntu-24.04\n'
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            build.check_public_graphs(self.built)

    def test_deploy_isolation_fails_closed(self):
        self.built[build.SETTLE] += "\n# operation == 'deploy'\n"
        with self.assertRaisesRegex(ValueError, 'deploy-only'):
            build.check_public_graphs(self.built)

    def test_strict_file_check_is_still_strict(self):
        with mock.patch.object(build, 'WORKFLOWS', KIT / 'no-such-workflows'), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(build.main(['--check']), 1)


if __name__ == '__main__':
    unittest.main()
