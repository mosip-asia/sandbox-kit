"""Pinned OBS settings and deliberate isolation from main MOSIP IAM."""
import copy
import json
import subprocess
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/implementation'))
import kit_environments as ke

REFERENCE = ke.reference()['id']
DOMAIN = ke.reference()['domain']
SELECTION_DOMAIN = ke.environment('hackathon-small')['domain']
from build_observation_inputs import compile_inputs, source_files, SOURCE


class ObservationInputs(unittest.TestCase):
    def credentials(self):
        return {key: str(index) * 32 for index, key in enumerate([
            'rancher_bootstrap_password', 'keycloak_admin_password', 'keycloak_database_password', 'postgres_admin_password', 'keycloak_management_password'])}

    def test_source_settings_and_isolated_iam(self):
        values = compile_inputs(self.credentials())
        self.assertEqual(values['rancher']['version'], '2.8.3')
        rancher = values['rancher']
        self.assertTrue(rancher['values']['useBundledSystemChart'])
        self.assertEqual(set(rancher['system_chart_values']), {'fleet', 'rancher-webhook', 'rancher-provisioning-capi'})
        self.assertIn('@sha256:', rancher['system_chart_values']['fleet']['agentImage']['tag'])
        self.assertIn('@sha256:', rancher['system_chart_values']['fleet']['gitjob']['gitjob']['tag'])
        for item in rancher['values']['extraEnv']:
            if item['name'] in ['CATTLE_AGENT_IMAGE', 'CATTLE_SHELL_IMAGE']:
                self.assertIn('@sha256:', item['value'])
        self.assertEqual(values['ingress-nginx']['values']['controller']['service']['nodePorts'], {'http': 30080, 'https': 30443})
        keycloak = values['keycloak']['values']
        self.assertEqual(keycloak['replicaCount'], 2)
        self.assertTrue(keycloak['serviceDiscovery']['enabled'])
        self.assertEqual(keycloak['image']['tag'], '1.2.0.1')
        self.assertEqual(keycloak['ingress']['hostname'], 'iam-observ.sandboxkit.sandbox.fixture.invalid')
        self.assertEqual(keycloak['auth']['adminPassword'], self.credentials()['keycloak_admin_password'])

    def test_missing_reused_and_short_credentials_denied(self):
        for credentials in [{}, dict.fromkeys(self.credentials(), 'x' * 32), dict(self.credentials(), postgres_admin_password='short')]:
            with self.assertRaises(ValueError):
                compile_inputs(credentials)

    def test_missing_generated_component_digest_denied(self):
        lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
        lock['reference_image_manifests'] = [r for r in lock['reference_image_manifests'] if r['image'] != 'rancher/gitjob:v0.9.4']
        with self.assertRaises(ValueError):
            compile_inputs(self.credentials(), lock=lock)

    def test_changed_pinned_source_denied(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for source in SOURCE.rglob('*'):
                if source.is_file():
                    target = root / source.relative_to(SOURCE)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(source.read_bytes())
            (root / 'observation/keycloak/install.sh').write_text('changed')
            with self.assertRaises(ValueError):
                source_files(root)


    def test_cli_creates_private_files_without_credential_output(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder); credential = root / 'credentials.json'; credential.write_text(json.dumps(self.credentials())); credential.chmod(0o600)
            result = subprocess.run([sys.executable, str(KIT/'scripts/implementation/build_observation_inputs.py'), '--credentials', str(credential), '--output', str(root/'output')], capture_output=True, text=True, check=True)
            self.assertEqual(len(list((root/'output').glob('*.json'))), 3)
            self.assertTrue(all(p.stat().st_mode & 0o077 == 0 for p in (root/'output').glob('*.json')))
            self.assertNotIn(self.credentials()['keycloak_admin_password'], result.stdout)


if __name__ == '__main__':
    unittest.main()
