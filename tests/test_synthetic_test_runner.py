"""The local test runner never overwrites the operator's configuration."""
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts/implementation'))
import run_synthetic_tests


class SyntheticRunner(unittest.TestCase):
    def test_only_the_temporary_copy_receives_the_fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'source'
            (root / 'tests/fixtures').mkdir(parents=True)
            (root / 'private').mkdir()
            (root / 'sandbox-kit.config.json').write_text('actual')
            (root / 'tests/fixtures/synthetic-kit-config.json').write_text('synthetic')
            (root / 'private/secret').write_text('private')
            result = run_synthetic_tests.prepare(root, Path(directory) / 'copy')
            self.assertEqual((root / 'sandbox-kit.config.json').read_text(), 'actual')
            self.assertEqual((result / 'sandbox-kit.config.json').read_text(), 'synthetic')
            self.assertFalse((result / 'private').exists())

    def test_a_symlinked_live_configuration_is_not_followed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'source'
            (root / 'tests/fixtures').mkdir(parents=True)
            target = Path(directory) / 'live-config'
            target.write_text('actual')
            (root / 'sandbox-kit.config.json').symlink_to(target)
            (root / 'tests/fixtures/synthetic-kit-config.json').write_text('synthetic')
            result = run_synthetic_tests.prepare(root, Path(directory) / 'copy')
            self.assertEqual(target.read_text(), 'actual')
            self.assertFalse((result / 'sandbox-kit.config.json').is_symlink())
            self.assertEqual((result / 'sandbox-kit.config.json').read_text(), 'synthetic')


if __name__ == '__main__':
    unittest.main()
