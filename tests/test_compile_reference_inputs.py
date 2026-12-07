"""The reference input compiler wrapper derives its configuration from the config and writes exactly the expected files."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'tests'))
import compile_reference_inputs as cri
import kit_environments as ke

REFERENCE = ke.reference()['id']

CACHE = KIT / 'private/upstream-artifacts'


class ReferenceConfiguration(unittest.TestCase):
    def test_the_reference_configuration_is_derived_from_the_config(self):
        env = ke.environment(REFERENCE)
        config = ke.reference_kit_configuration(REFERENCE)
        self.assertEqual(config, {'profile': 'rdi-reference', 'environment': REFERENCE, 'domain': env['domain'], 'cluster_id': None,
                                  'offline_fixture': False, 'workload_values': {}, 'capabilities': {'esignet': {'enabled': False}, 'mosip_captcha': {'enabled': False}}})
        self.assertEqual(ke.reference_kit_configuration(REFERENCE, 'c-m-abc12', True)['cluster_id'], 'c-m-abc12')
        self.assertIs(ke.reference_kit_configuration(REFERENCE, offline_fixture=True)['offline_fixture'], True)

    def test_the_other_helper_still_refuses_the_reference_and_this_one_refuses_selection_profiles(self):
        with self.assertRaisesRegex(ValueError, 'reviewed private inputs'):
            ke.kit_configuration(REFERENCE)
        with self.assertRaisesRegex(ValueError, 'reference profile'):
            ke.reference_kit_configuration('hackathon-small')

    def test_the_expected_file_sets_match_the_retained_reference_review(self):
        self.assertEqual(len(cri.PREREQUISITES), 11)
        self.assertEqual(cri.OBSERVATION, {'ingress-nginx', 'keycloak', 'rancher'})




if __name__ == '__main__':
    unittest.main()
