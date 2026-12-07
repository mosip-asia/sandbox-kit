"""The unfinished public entry must not be silently enabled by configuration."""
import copy
import datetime
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
import kit_environments as ke
sys.path.insert(0, str(KIT / 'tests'))
from rdi_public_config import rdi_public
import public_access_routes as routes
import reference_cluster
import reference_transport
import review_preparation as preparation


class PublicAccessConfiguration(unittest.TestCase):
    def setUp(self):
        self.config = rdi_public(ke.load())
        self.environment = ke.reference(self.config)['id']

    def problems(self, setting):
        config = copy.deepcopy(self.config)
        config['environments'][self.environment]['public_access'] = setting
        return ke.check(config, only_environment=self.environment)

    def test_omitted_and_empty_are_private(self):
        self.assertEqual(ke.check(self.config, only_environment=self.environment), [])
        self.assertEqual(self.problems({'applications': []}), [])
        config = copy.deepcopy(self.config)
        config['environments'][self.environment].pop('public_access', None)
        self.assertEqual(ke.selected_public_applications(self.environment, config), [])

    def test_selection_is_closed_and_returns_only_the_supported_pair(self):
        self.assertEqual(ke.PUBLIC_APPLICATIONS, routes.APPROVED_APPLICATIONS)
        for invalid in ({'applications': ['kibana']}, {'applications': ['register-id', 'register-id']},
                        {'applications': 'register-id'}, {'applications': [None]}, {'applications': [], 'hosts': ['example.org']}, None):
            with self.subTest(setting=invalid):
                self.assertTrue(any('public_access' in message for message in self.problems(invalid)))
        self.assertTrue(any('together' in message for message in self.problems({'applications': ['register-id']})))
        self.assertEqual(self.problems({'applications': ['register-id', 'iam']}), [])
        selected = copy.deepcopy(self.config)
        selected['environments'][self.environment]['public_access'] = {'applications': ['register-id', 'iam']}
        self.assertEqual(ke.selected_public_applications(self.environment, selected), ['register-id', 'iam'])
        selected['environments'][self.environment]['public_access'] = {'applications': ['iam', 'register-id']}
        self.assertEqual(ke.selected_public_applications(self.environment, selected), ['register-id', 'iam'])
        with self.assertRaisesRegex(ValueError, 'not declared'):
            ke.selected_public_applications('unknown', selected)

    def test_selection_is_profile_and_dns_scoped(self):
        env = {'profile': 'other-profile', 'dns_records': False, 'public_access': {'applications': ['register-id']}}
        problems = ke.public_access_problems('example', env, None)
        self.assertTrue(any('rdi-reference and hackathon' in message for message in problems))
        self.assertTrue(any('managed DNS' in message for message in problems))
        self.assertTrue(any('together' in message for message in problems))

    def test_host_preparation_binds_selection_into_the_reviewed_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            kit, bundle = root / 'kit', root / 'bundle'
            kit.mkdir()
            bundle.mkdir()
            (kit / 'upstream-lock.json').write_text('{}')
            (bundle / 'ssh-key').write_bytes(b'fixture')
            (bundle / 'host-review.json').write_text(json.dumps({
                'scope': self.environment + '-reference-host-bootstrap',
                'ssh_key_sha256': hashlib.sha256(b'fixture').hexdigest(),
                'public_applications': ['stale'],
            }))
            review = {'environment': self.environment, 'stages': {'hosts': {'host_bootstrap': {
                'review': {'path': preparation.BUNDLE + 'host-review.json'},
                'inventory': {'path': preparation.BUNDLE + 'inventory.json'}}, 'bound_files': []}}}
            fetch = lambda name, target: target.write_text('{}')
            now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
            with patch.object(preparation, 'operation_scope', return_value={'profile': 'rdi-reference'}), \
                 patch.object(preparation, 'stage_rebind', side_effect=lambda value, kit: value), \
                 patch.object(preparation, 'replace_bound'), patch.object(reference_cluster, 'verify_inventory', return_value={}), \
                 patch.object(reference_transport, 'source_hashes', return_value={}), \
                 patch.object(ke, 'selected_public_applications', return_value=[]) as selected:
                result = preparation.hosts_prepare(review, bundle, fetch, now, kit=kit)
            selected.assert_called_once_with(self.environment)
            host_review = json.loads((bundle / 'host-review.json').read_text())
            self.assertEqual(host_review['public_applications'], [])
            self.assertEqual(result['stages']['hosts']['host_bootstrap']['review']['sha256'],
                             hashlib.sha256((bundle / 'host-review.json').read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
