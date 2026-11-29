"""Reviews bind source files by their path on the runner, which follows the repository's name: a fork or a renamed repository must not bind another one's paths."""
from pathlib import Path
import re
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
for folder in ('scripts/operations', 'scripts/implementation'):
    sys.path.insert(0, str(KIT / folder))

import kit_environments as ke


class RunnerSourcePath(unittest.TestCase):
    def test_it_follows_the_configured_repository_name(self):
        self.assertEqual(ke.runner_source_path({'github': {'repository': 'someone/sandbox-kit'}}), '/home/runner/work/sandbox-kit/sandbox-kit/')
        name = ke.load()['github']['repository'].split('/')[1]
        import reference_stage_inputs, review_preparation, selection_esignet, selection_template
        for module in (reference_stage_inputs, review_preparation, selection_esignet, selection_template):
            self.assertEqual(module.SOURCE, '/home/runner/work/%s/%s/' % (name, name), module.__name__)

    def test_no_script_or_workflow_spells_out_a_checkout_path_of_a_repository(self):
        found = []
        for path in list((KIT / 'scripts').rglob('*.py')) + list((KIT / 'scripts').rglob('*.sh')) + list((KIT / '.github').rglob('*.yml')):
            for number, line in enumerate(path.read_text().splitlines(), 1):
                if re.search(r'/home/runner/work/(?!_temp\b)[A-Za-z0-9_.-]+/', line):
                    found.append('%s:%d' % (path.relative_to(KIT), number))
        self.assertEqual(found, [])


if __name__ == '__main__':
    unittest.main()
