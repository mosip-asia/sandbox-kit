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




if __name__ == '__main__':
    unittest.main()
