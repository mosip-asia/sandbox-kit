"""Tests for deriving the live MOSIP workload contract from a retained platform bundle."""
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
import unittest.mock

KIT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(KIT / 'scripts/operations'), str(KIT / 'scripts/implementation')]

import mosip_review_runner as runner
import workload_contract as wc

RETAINED = KIT / 'private/hackathon-small/workload-contract.pre-esignet.template.json'
WORK = KIT / 'private/2026-11-15-hackathon-chain/work'
LOCK = json.loads((KIT / 'upstream-lock.json').read_bytes())
try:
    HELM = wc.helm_binary(LOCK, [KIT / 'private/upstream-artifacts', KIT / 'private/2.6-storage-runner/artifacts'])
except Exception:
    HELM = None


@unittest.skipUnless(RETAINED.is_file() and (WORK / 'mosip/mosip.tfvars.json').is_file() and
                     (WORK / 'platform/main.tfvars.json').is_file() and HELM,
                     'retained hackathon bundle and locked Helm are required')
class MosipContract(unittest.TestCase):
    def test_mosip_review_requires_a_successful_latest_platform_apply_and_inspection(self):
        state = {'stages': {'platform': [['planned', 'authorized', 'applying', 'applied']]}}
        inspection = {'plan_comparison': {'consistent': True}}
        runner._require_platform_apply(state, 1, inspection)
        for attempt, changed_state, changed_inspection in (
                (1, {'stages': {'platform': [['planned', 'failed']]}}, inspection),
                (1, {'stages': {'platform': [['planned', 'applied'], ['planned', 'applied']]}}, inspection),
                (1, state, {'plan_comparison': {'consistent': False}})):
            with self.subTest(attempt=attempt, state=changed_state, inspection=changed_inspection):
                with self.assertRaises(ValueError):
                    runner._require_platform_apply(changed_state, attempt, changed_inspection)

    def test_review_runner_contract_matches_the_retained_contract(self):
        from kit_environments import environment as declared
        from profile_selection import for_environment, module_components
        # The retained chain and its contract predate the portals groups, so they are compared in the group state they were built in.
        environment = declared('hackathon-small')
        environment['optional_groups'] = dict(environment['optional_groups'], portals=False, **{'portal-services': False})
        selection = for_environment(environment)
        mosip = json.loads((WORK / 'mosip/mosip.tfvars.json').read_bytes())['selection']
        inputs = {component['name']: json.loads((WORK / 'mosip/inputs' / (component['name'] + '.json')).read_bytes())
                  for component in module_components(selection)}
        charts = {component['name']: (WORK / 'mosip/charts' / Path(mosip['chart_paths'][component['name']]).name).read_bytes()
                  for component in module_components(selection)}
        with tempfile.TemporaryDirectory(prefix='mosip-contract-test-') as temporary:
            platform = Path(temporary) / 'platform'
            shutil.copytree(WORK / 'platform', platform)
            import kit_environments
            real = kit_environments.environment
            def retained_state(env_id, config=None):
                row = real(env_id, config)
                row['optional_groups'] = dict(row['optional_groups'], portals=False, **{'portal-services': False})
                return row
            with unittest.mock.patch.object(kit_environments, 'environment', retained_state):
                made = json.loads(runner._workload_contract('hackathon-small', inputs, charts, platform, LOCK, HELM))
        retained = json.loads(RETAINED.read_bytes())
        shape = lambda value: {(r['kind'], r['namespace'], r['name']): (r['replicas'], tuple(r['images']))
                               for r in value['resources']}
        self.assertEqual(made['cluster_uid'], wc.UID_PLACEHOLDER)
        self.assertEqual(shape(made), shape(retained))


if __name__ == '__main__':
    unittest.main()
