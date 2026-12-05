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


@unittest.skipUnless(CACHE.is_dir(), 'locked chart cache required')
class Compile(unittest.TestCase):
    def test_secret_free_inputs_are_written_and_the_output_directory_is_never_reused(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / 'inputs'
            written = cri.compile_inputs(REFERENCE, output, CACHE, KIT / 'upstream-lock.json', 'c-m-fixture', True)
            self.assertIn('iam-contract.json', written)
            self.assertEqual({w for w in written if w.startswith('prerequisites/')}, {'prerequisites/%s.json' % n for n in cri.PREREQUISITES})
            self.assertEqual(json.loads((output / 'kit-configuration.json').read_text())['cluster_id'], 'c-m-fixture')
            self.assertEqual(oct((output / 'kit-configuration.json').stat().st_mode & 0o777), '0o600')
            with self.assertRaises(FileExistsError):
                cri.compile_inputs(REFERENCE, output, CACHE, KIT / 'upstream-lock.json', 'c-m-fixture', True)

    @unittest.skipUnless((KIT / 'private/production-inputs/credentials/external.json').is_file(), 'retained credentials required')
    def test_external_inputs_are_the_seventeen_the_retained_review_binds(self):
        import registered_config
        enabled = registered_config.patched(**{REFERENCE.replace('-', '_'): {'mosip_captcha': True}})      # the retained review and its credentials were made with CAPTCHA on
        enabled.start()
        self.addCleanup(enabled.stop)
        import reference_credentials as rc
        retained = json.loads((KIT / 'private/production-inputs/credentials/external.json').read_text())
        document, _ = rc.merged(retained, 'p' * 40)  # a throwaway database password: nothing is deployed
        with tempfile.TemporaryDirectory() as folder:
            credentials = Path(folder) / 'external.json'
            credentials.write_text(json.dumps(document))
            credentials.chmod(0o600)  # the compilers refuse credential files that are not private
            written = cri.compile_inputs(REFERENCE, Path(folder) / 'inputs', CACHE, KIT / 'upstream-lock.json', 'c-m-fixture', True,
                                         external_credentials=credentials)
            self.assertEqual({w for w in written if w.startswith('external/')}, {'external/%s.json' % n for n in cri.EXTERNAL})
            self.assertEqual(len(cri.EXTERNAL), 17)

    @unittest.skipUnless((KIT / 'private/production-inputs/credentials/mosip.json').is_file() and (KIT / 'private/locked-source-git').is_dir(),
                         'retained credentials and the locked source Git cache required')
    def test_mosip_inputs_and_schema_contracts(self):
        with tempfile.TemporaryDirectory() as folder:
            credentials = Path(folder) / 'mosip.json'
            credentials.write_bytes((KIT / 'private/production-inputs/credentials/mosip.json').read_bytes())
            credentials.chmod(0o600)
            written = cri.compile_inputs(REFERENCE, Path(folder) / 'inputs', CACHE, KIT / 'upstream-lock.json', 'c-m-fixture', True,
                                         mosip_credentials=credentials, git_cache=KIT / 'private/locked-source-git')
            self.assertIn('schema-contracts.json', written)
            self.assertEqual(len([w for w in written if w.startswith('mosip/')]), cri.MOSIP_INPUTS)
            self.assertIn('mosip/conf-secrets.json', written)

    def test_a_selection_environment_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(ValueError, 'reference profile'):
                cri.compile_inputs('hackathon-small', Path(folder) / 'inputs', CACHE, KIT / 'upstream-lock.json')


if __name__ == '__main__':
    unittest.main()
