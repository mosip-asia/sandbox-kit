"""Dependency manifests stay pinned; each review binds the current executing sources."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
import foundation_runner as runner


@unittest.skipUnless((KIT / '.github/workflows/sandbox-kit-foundation.yml').is_file(), 'maintainer workflow not shipped')
class FoundationLockContract(unittest.TestCase):
    def setUp(self):
        self.lock = json.loads((KIT / 'upstream-lock.json').read_bytes())

    def test_lock_pins_dependency_manifests(self):
        section = self.lock['foundation_test']
        self.assertEqual(section['source_hashes'], runner.dependency_sources())
        self.assertTrue(section['artifact_hashes'])
        runner.verify_contract(self.lock)

    def test_editing_a_pinned_dependency_manifest_invalidates_the_lock(self):
        changed = dict(runner.dependency_sources(), **{'terraform/os-package-lock.json': '0' * 64})
        with patch.object(runner, 'dependency_sources', return_value=changed):
            with self.assertRaisesRegex(ValueError, 'not bound by the current upstream lock'):
                runner.verify_contract(self.lock)

    def test_the_other_kit_source_records_are_current(self):
        import hashlib
        for key in ('reference_execution_preparation', 'mosip_application_preparation', 'reference_platform'):
            for path, digest in self.lock[key].get('source_hashes', {}).items():
                self.assertEqual(hashlib.sha256((KIT / path).read_bytes()).hexdigest(), digest, key + ': ' + path)

    def test_a_changed_dependency_pin_is_still_rejected(self):
        tampered = copy.deepcopy(self.lock)
        name = sorted(tampered['foundation_test']['artifact_hashes'])[0]
        tampered['foundation_test']['artifact_hashes'][name] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'not bound by the current upstream lock'):
            runner.verify_contract(tampered)

    def test_the_contract_cannot_be_widened_or_enabled_through_the_lock(self):
        for field, value in [('runtime_accepted', True), ('excluded', []), ('scope', 'other')]:
            changed = copy.deepcopy(self.lock)
            changed['foundation_test'][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                runner.verify_contract(changed)

    def test_a_review_still_binds_the_executing_sources(self):
        base = {'schema_version': 1, 'scope': 'sandboxkit-small-foundation-test',
                'lock_sha256': runner.sha(KIT / 'upstream-lock.json')}
        with tempfile.TemporaryDirectory() as folder:
            def review(sources):
                path = Path(folder) / 'review.json'
                path.write_text(json.dumps(dict(base, source_hashes=sources)))
                return path, runner.sha(path)
            path, digest = review(runner.sources())
            self.assertEqual(runner.verify_review(path, digest)['scope'], base['scope'])
            stale = dict(runner.sources(), **{'scripts/operations/with_guard.py': '0' * 64})
            path, digest = review(stale)
            with self.assertRaisesRegex(ValueError, 'Lock or executing sources differ from review'):
                runner.verify_review(path, digest)
            base['lock_sha256'] = '0' * 64  # a review prepared against a different lock is refused too
            path, digest = review(runner.sources())
            with self.assertRaisesRegex(ValueError, 'Lock or executing sources differ from review'):
                runner.verify_review(path, digest)


class LockPinsDependenciesOnly(unittest.TestCase):
    def test_group_consumers_are_gone_and_the_dependency_closure_remains(self):
        lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
        self.assertNotIn('group_consumers', lock)
        self.assertEqual(set(lock['group_artifacts']), set(lock['deployment_groups']))
        self.assertTrue(lock['group_artifacts']['foundation'])
        for name in ('scripts/operations/verify_upstream_lock.py', 'scripts/implementation/assemble_upstream_lock.py',
                     'scripts/implementation/check_upstream_lock_gate.py'):
            self.assertNotIn("['group_consumers']", (KIT / name).read_text().replace("'group_consumers'] =", ''), name)
            self.assertNotIn("get('group_consumers'", (KIT / name).read_text(), name)

    def test_the_esignet_manifest_records_the_current_lock_hash(self):
        supplement = json.loads((KIT / 'terraform/esignet-lock.json').read_bytes())
        self.assertEqual(supplement['baseline_lock_sha256'], runner.sha(KIT / 'upstream-lock.json'))


if __name__ == '__main__':
    unittest.main()
