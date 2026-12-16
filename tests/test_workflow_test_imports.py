"""Test files a workflow runs by name must import on their own.

The workflows run these as a gate, each in its own process. A missing import path passes in the full suite, where an earlier test file
has already added it, and then stops pause, resume and destroy.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]


class WorkflowTestImports(unittest.TestCase):
    def test_every_named_test_file_imports_alone(self):
        text = ''.join(path.read_text() for path in sorted((KIT / '.github/workflows').glob('*.yml')))
        patterns = set(re.findall(r"discover -s tests -p '([^']+)'", text))
        files = sorted({path.stem for pattern in patterns for path in (KIT / 'tests').glob(pattern)})
        self.assertIn('test_public_entry_plan', files)

        def load(name):
            done = subprocess.run([sys.executable, '-c', "import sys; sys.path.insert(0, 'tests'); import " + name],
                                  cwd=KIT, capture_output=True, text=True, timeout=120)
            return None if done.returncode == 0 else name + ': ' + (done.stderr.strip().splitlines() or ['failed'])[-1]

        with ThreadPoolExecutor(8) as pool:
            self.assertEqual([problem for problem in pool.map(load, files) if problem], [])


if __name__ == '__main__':
    unittest.main()
