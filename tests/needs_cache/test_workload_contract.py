"""The generated workload contract, and `verify` failing closed without one."""
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import workload_contract as wc
from kit_environments import reference

DIGEST = '@sha256:' + '1' * 64
OTHER = '@sha256:' + '2' * 64


def deployment(name, replicas=2, images=('reg/app' + DIGEST,), init=(), namespace=None):
    pod = {'containers': [{'name': 'c%d' % i, 'image': image} for i, image in enumerate(images)]}
    if init:
        pod['initContainers'] = [{'name': 'i%d' % i, 'image': image} for i, image in enumerate(init)]
    meta = {'name': name}
    if namespace:
        meta['namespace'] = namespace
    spec = {'template': {'spec': pod}}
    if replicas is not None:
        spec['replicas'] = replicas
    return {'kind': 'Deployment', 'metadata': meta, 'spec': spec}


NO_PIN = mock.patch.multiple('pin_manifest_images', pin_images=lambda *a: 0, pin_operator_images=lambda *a: 0)










RETAINED = KIT / 'private/hackathon-small/workload-contract.pre-esignet.template.json'
WORK = KIT / 'private/2026-11-15-hackathon-chain/work'
HELM = None
try:
    import json as _json
    HELM = wc.helm_binary(_json.loads((KIT / 'upstream-lock.json').read_text()), [KIT / 'private/upstream-artifacts', KIT / 'private/2.6-storage-runner/artifacts'])
except Exception:
    HELM = None


@unittest.skipUnless(RETAINED.is_file() and (WORK / 'mosip/mosip.tfvars.json').is_file() and (WORK / 'platform/main.tfvars.json').is_file() and HELM,
                     'retained contract, a built hackathon chain and a runnable locked Helm required')
class AgainstTheRetainedHackathonContract(unittest.TestCase):
    def test_the_generated_contract_equals_the_retained_one_workload_for_workload(self):
        from kit_environments import environment as declared
        from profile_external_inputs import external_releases
        from profile_selection import for_environment, module_components
        # The retained chain and its contract predate the portals groups, so they are compared in the group state they were built in.
        environment = declared('hackathon-small')
        environment['optional_groups'] = dict(environment['optional_groups'], portals=False, **{'portal-services': False})
        selection = for_environment(environment)
        releases = []
        mosip = json.loads((WORK / 'mosip/mosip.tfvars.json').read_text())['selection']
        for component in module_components(selection):
            name = component['name']
            releases.append({'name': name, 'namespace': component['namespace'], 'chart': WORK / 'mosip/charts' / Path(mosip['chart_paths'][name]).name,
                             'value': json.loads((WORK / 'mosip/inputs' / (name + '.json')).read_text())})
        external = json.loads((WORK / 'platform/main.tfvars.json').read_text())['selection']['external']
        for component in external_releases(selection):
            name = component['name']
            releases.append({'name': name, 'namespace': component['namespace'], 'plain_sets': True,
                             'chart': WORK / 'platform/charts' / Path(external['chart_paths'][name]).name,
                             'value': json.loads((WORK / 'platform/inputs/external' / (name + '.json')).read_text())})
        lock = json.loads((KIT / 'upstream-lock.json').read_text())
        made = wc.contract('x', releases, lock, HELM)
        shape = lambda value: {(r['kind'], r['namespace'], r['name']): (r['replicas'], tuple(r['images'])) for r in value['resources']}
        retained = json.loads(RETAINED.read_text())
        self.assertEqual(len(made['resources']), 48)
        self.assertEqual(shape(made), shape(retained))


if __name__ == '__main__':
    unittest.main()
