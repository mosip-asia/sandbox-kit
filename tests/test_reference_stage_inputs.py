"""The reference platform layer variables are derived from the lock and the compiled inputs, and match the retained review."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'tests'))
import compile_reference_inputs as cri
import reference_credentials as rc
import reference_stage_inputs as rsi
import kit_machines as km
import kit_environments as ke

REFERENCE = ke.reference()['id']

RETAINED_REVIEW = KIT / 'private/2026-10-24-convergence/platform-plan/main.tfvars.json'
CREDENTIALS = KIT / 'private/production-inputs/credentials'
CACHE = KIT / 'private/upstream-artifacts'


class Helpers(unittest.TestCase):
    def test_locked_charts_by_layer_and_conflicts(self):
        lock = {'charts': [{'sha256': 'a' * 64, 'uses': [{'layer': 'external', 'release': 'kafka'}, {'layer': 'prereq', 'release': 'mesh'}]},
                           {'sha256': 'b' * 64, 'uses': [{'layer': 'external', 'release': 'minio'}]}]}
        self.assertEqual(rsi.locked_charts(lock, 'external'), {'kafka': 'a' * 64, 'minio': 'b' * 64})
        lock['charts'].append({'sha256': 'c' * 64, 'uses': [{'layer': 'external', 'release': 'kafka'}]})
        with self.assertRaisesRegex(ValueError, 'Two locked charts'):
            rsi.locked_charts(lock, 'external')

    def test_observation_charts_need_exactly_the_recorded_pair_and_the_locked_keycloak(self):
        lock = {'charts': [{'sha256': 'k' * 64, 'uses': [{'layer': 'external', 'release': 'keycloak'}]}]}
        record = {'charts': [{'name': 'rancher', 'sha256': 'r' * 64}, {'name': 'ingress-nginx', 'sha256': 'i' * 64}]}
        self.assertEqual(rsi.observation_charts(record, lock), {'rancher': 'r' * 64, 'ingress-nginx': 'i' * 64, 'keycloak': 'k' * 64})
        with self.assertRaisesRegex(ValueError, 'Rancher and ingress-nginx'):
            rsi.observation_charts({'charts': [{'name': 'rancher', 'sha256': 'r' * 64}]}, lock)

    def test_input_records_name_the_runner_path_and_the_digest_and_refuse_a_missing_input(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / 'mesh.json').write_bytes(b'{}')
            records = rsi.input_records(folder, ['mesh'], 'inputs/prerequisites/')
            self.assertEqual(records, {'mesh': {'path': rsi.BUNDLE + 'inputs/prerequisites/mesh.json', 'sha256': rsi.digest(b'{}')}})
            with self.assertRaisesRegex(ValueError, 'missing'):
                rsi.input_records(folder, ['absent'], 'inputs/')


@unittest.skipUnless(RETAINED_REVIEW.is_file() and CACHE.is_dir() and (CREDENTIALS / 'external.json').is_file(), 'retained review, cache and credentials required')
class AgainstTheRetainedReview(unittest.TestCase):
    def test_generated_reference_object_matches_the_retained_platform_review(self):
        import registered_config
        enabled = registered_config.patched(**{REFERENCE.replace('-', '_'): {'mosip_captcha': True}})      # the retained review and its credentials were made with CAPTCHA on
        enabled.start()
        self.addCleanup(enabled.stop)
        retained = json.loads(RETAINED_REVIEW.read_text())
        lock = json.loads((KIT / 'upstream-lock.json').read_text())
        record = json.loads((KIT / 'terraform/upstream/observation-artifacts.json').read_text())
        with tempfile.TemporaryDirectory() as folder:
            external, _ = rc.merged(json.loads((CREDENTIALS / 'external.json').read_text()), 'p' * 40)
            path = Path(folder) / 'external.json'
            path.write_text(json.dumps(external)); path.chmod(0o600)
            compiled = Path(folder) / 'compiled'
            cri.compile_inputs(REFERENCE, compiled, CACHE, KIT / 'upstream-lock.json', 'c-m-fixture', True,
                               observation_credentials=CREDENTIALS / 'observation.json', external_credentials=path)
            made = rsi.platform_tfvars(km.contract_configuration(REFERENCE), compiled, lock, record)['reference']
        old = retained['reference']
        self.assertEqual(set(made), set(old))
        for key in ('stage', 'main_kubeconfig_path', 'observation_kubeconfig_path', 'lock_path', 'postrenderer_path'):
            self.assertEqual(made[key], old[key], key)
        self.assertEqual(made['storage']['chart_path'], old['storage']['chart_path'])
        for group in ('prerequisites', 'external', 'observation'):
            self.assertEqual(made[group]['chart_paths'], old[group]['chart_paths'], group)
            self.assertEqual({n: r['path'] for n, r in made[group]['inputs'].items()}, {n: r['path'] for n, r in old[group]['inputs'].items()}, group)

    @unittest.skipUnless((KIT / 'private/2026-10-24-convergence/mosip-plan/mosip.tfvars.json').is_file() and (CREDENTIALS / 'mosip.json').is_file(),
                         'retained MOSIP review and credentials required')
    def test_generated_mosip_variables_match_the_retained_mosip_review(self):
        retained = json.loads((KIT / 'private/2026-10-24-convergence/mosip-plan/mosip.tfvars.json').read_text())
        lock = json.loads((KIT / 'upstream-lock.json').read_text())
        with tempfile.TemporaryDirectory() as folder:
            credentials = Path(folder) / 'mosip.json'
            credentials.write_bytes((CREDENTIALS / 'mosip.json').read_bytes()); credentials.chmod(0o600)
            compiled = Path(folder) / 'compiled'
            cri.compile_inputs(REFERENCE, compiled, CACHE, KIT / 'upstream-lock.json', 'c-m-fixture', True, mosip_credentials=credentials)
            made = rsi.mosip_tfvars(km.contract_configuration(REFERENCE), compiled, lock)
        old = retained['applications']
        self.assertEqual(set(made['applications']), set(old))
        for key in ('kubeconfig_path', 'lock_path', 'postrenderer_path', 'chart_paths'):
            self.assertEqual(made['applications'][key], old[key], key)
        self.assertEqual({n: r['path'] for n, r in made['applications']['inputs'].items()}, {n: r['path'] for n, r in old['inputs'].items()})

    def test_the_contract_configuration_matches_apart_from_role_order(self):
        retained = json.loads(RETAINED_REVIEW.read_text())['configuration']
        made = km.contract_configuration(REFERENCE)
        self.assertEqual(made['environment_id'], REFERENCE)
        self.assertEqual(made['dns_suffix'], ke.reference()['dns_suffix'])
        # The retained review belongs to an earlier account and DNS suffix.
        for field in ('environment_id', 'dns_suffix'):
            retained[field] = made[field]
        norm = lambda o: {k: norm(v) for k, v in o.items()} if isinstance(o, dict) else sorted(json.dumps(norm(x)) for x in o) if isinstance(o, list) else o
        self.assertEqual(norm(made), norm(retained))


if __name__ == '__main__':
    unittest.main()
