"""Protected transport handoffs compile into exact platform-layer tfvars."""
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/implementation'))
import kit_environments as ke

REFERENCE = ke.reference()['id']
DOMAIN = ke.reference()['domain']
import reference_inputs
from reference_inputs import GROUPS, build_tfvars, write_tfvars, verify_tfvars_artifact


def digest(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class ReferenceInputs(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.kubes = {}
        for cluster in ('main', 'observ'):
            path = self.root / (cluster + '.kubeconfig')
            path.write_text('fixture ' + cluster)
            path.chmod(0o600)
            self.kubes[cluster] = {'path': str(path), 'sha256': digest(path)}
        self.config = {'environment_id': 'sandboxkit', 'shared_base_id': 'shared-kit', 'profile': 'rdi-reference',
                       'dns_suffix': 'sandbox.fixture.invalid',
                       'tags': {'Purpose': 'offline-fixture'},
                       'environment_vms': {}, 'shared_vms': {}, 'shared_inventory_complete': True, 'workload_settings': {}}
        self.artifacts = {'lock_path': str(KIT / 'upstream-lock.json'),
                          'postrenderer_path': str(KIT / 'scripts/operations/pin_manifest_images.py'),
                          'storage_chart': {}, 'observation': {}, 'prerequisites': {}, 'external': {}}
        storage = self.root / 'csi.tgz'; storage.write_bytes(b'fixture package');
        self.artifacts['storage_chart'] = {'path': str(storage), 'sha256': 'b629c5fa9543223339952d9f7c478189c2e8f8695846f513b8d2a45ded7a5ac9'}
        for group, (charts, inputs) in GROUPS.items():
            rows = {'chart_paths': {}, 'inputs': {}}
            for name in charts:
                path = self.root / (group + '-' + name + '.tgz'); path.write_bytes(('chart:' + name).encode()); path.chmod(0o644)
                rows['chart_paths'][name] = {'path': str(path), 'sha256': digest(path)}
            for name in inputs:
                path = self.root / (group + '-' + name + '.json'); path.write_text('{"fixture":true}'); path.chmod(0o600)
                rows['inputs'][name] = {'path': str(path), 'sha256': digest(path)}
            self.artifacts[group] = rows

    def tearDown(self): self.temp.cleanup()

    def build(self, handoffs=None):
        handoffs = handoffs or {'main_kubeconfig': self.kubes['main'], 'observ_kubeconfig': self.kubes['observ'],
                                'main_nfs_server': '10.30.1.9', 'observ_nfs_server': '10.30.2.4'}
        original = reference_inputs.file_sha
        def locked_sha(path):
            return self.artifacts['storage_chart']['sha256'] if Path(path).name == 'csi.tgz' else original(path)
        with patch('reference_inputs.file_sha', side_effect=locked_sha):
            return build_tfvars(self.config, handoffs, self.artifacts)

    def test_exact_groups_hashes_contexts_and_nfs_owners_bind(self):
        value = self.build()
        reference = value['reference']
        self.assertNotEqual(reference['main_kubeconfig_path'], reference['observation_kubeconfig_path'])
        self.assertEqual(reference['storage']['main_server'], '10.30.1.9')
        self.assertEqual(reference['storage']['observation_server'], '10.30.2.4')
        self.assertEqual(set(reference['external']['inputs']), GROUPS['external'][1])
        self.assertEqual(set(reference['prerequisites']['chart_paths']), GROUPS['prerequisites'][0])

    def test_changed_paths_permissions_or_cluster_owner_are_denied(self):
        bad = {'main_kubeconfig': self.kubes['main'], 'observ_kubeconfig': self.kubes['main'],
               'main_nfs_server': '10.30.1.9', 'observ_nfs_server': '10.30.2.4'}
        with self.assertRaises(ValueError): self.build(bad)
        path = Path(self.kubes['main']['path']); path.chmod(0o644)
        with self.assertRaises(ValueError): self.build()
        path.chmod(0o600)
        self.config['tags']['sandbox-kit-environment'] = 'shared-sandbox-kit'
        with self.assertRaises(ValueError): self.build()

    def test_tfvars_writer_uses_exclusive_private_output(self):
        variables = self.build()
        path = self.root / 'work' / 'platform.tfvars.json'
        result = write_tfvars(path, variables)
        self.assertEqual(result['mode'], '0600')
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertTrue(verify_tfvars_artifact(result, result['sha256'])['verified'])
        with self.assertRaises(ValueError): verify_tfvars_artifact(result, '0' * 64)
        path.write_text('{}')
        path.chmod(0o600)
        with self.assertRaises(ValueError): verify_tfvars_artifact(result, result['sha256'])
        with self.assertRaises(ValueError): write_tfvars(path, variables)

    def test_input_names_match_composed_terraform_owners(self):
        owners = {
            'observation': [KIT / 'terraform/modules/observation/main.tf'],
            'prerequisites': [KIT / 'terraform/modules/platform-prerequisites/main.tf', KIT / 'terraform/modules/platform-logging/main.tf'],
            'external': [KIT / 'terraform/modules/external-services/main.tf', KIT / 'terraform/modules/external-bootstrap/main.tf'],
        }
        import re
        for group, paths in owners.items():
            charts, inputs = GROUPS[group]
            chart_refs = set()
            input_refs = set()
            for path in paths:
                data = path.read_text()
                chart_refs.update(re.findall(r'var\.chart_paths\["([^"]+)"\]', data))
                input_refs.update(re.findall(r'var\.inputs\["([^"]+)"\]', data))
            self.assertEqual(chart_refs, charts, group + ' chart input map drift')
            self.assertEqual(input_refs, inputs, group + ' compiled input map drift')


if __name__ == '__main__': unittest.main()
