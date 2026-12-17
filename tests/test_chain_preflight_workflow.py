"""The standalone preflight workflow runs locally without AWS or secret output."""
import json
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import textwrap
import unittest
import sys

KIT = Path(__file__).resolve().parents[1]
WORKFLOW = KIT / '.github/workflows/sandbox-kit-chain-preflight.yml'
sys.path.insert(0, str(KIT / 'scripts/operations'))
import masterdata_source_lock_check as lock_check


class PreflightWorkflowTests(unittest.TestCase):
    def test_host_bootstrap_pins_are_checked_before_provisioning(self):
        self.assertEqual(lock_check.check_host_sources(), 1)
        with tempfile.TemporaryDirectory() as directory:
            kit = Path(directory)
            manifest = kit / 'terraform/upstream/infra-foundation/source-manifest.json'
            manifest.parent.mkdir(parents=True, exist_ok=True)
            template = manifest.parent / 'template.yaml'
            template.write_bytes(b'upstream template')
            derived = manifest.parent / 'rke2-templates.json'
            derived.write_bytes(b'{}')
            manifest.write_text(json.dumps({'k8s_infra_commit': '3c6e5c4e379e0f26bfa9cf31ad762d9037764bc1',
                'files_sha256': {'template.yaml': hashlib.sha256(template.read_bytes()).hexdigest()},
                'derived_rke2_templates_sha256': hashlib.sha256(derived.read_bytes()).hexdigest()}))
            digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
            lock = kit / 'upstream-lock.json'
            lock.write_text(json.dumps({'reference_host_bootstrap': {'source_manifest_sha256': digest}}))
            self.assertEqual(lock_check.check_host_sources(kit), 1)
            for path in (manifest, template, derived):
                original = path.read_bytes()
                path.write_bytes(b'changed')
                with self.subTest(path=path.name), self.assertRaises(ValueError):
                    lock_check.check_host_sources(kit)
                path.write_bytes(original)

    def test_source_bound_masterdata_lock_is_checked_before_aws_or_chain_start(self):
        text = WORKFLOW.read_text()
        self.assertIn('python3 scripts/operations/masterdata_source_lock_check.py', text)
        self.assertLess(text.index('masterdata_source_lock_check.py'),
                        text.index('Obtain AWS read credentials'))

    def test_workflow_has_read_only_dispatch_and_sha_checkout(self):
        text = WORKFLOW.read_text()
        self.assertNotIn('workflow_dispatch:', text)
        self.assertIn('ref: ${{ github.sha }}', text)
        self.assertIn('persist-credentials: false', text)
        self.assertIn('contents: read', text)
        self.assertIn('workflow_call:', text)
        self.assertIn('id-token: write', text)
        self.assertIn('configure-aws-credentials', text)
        for name in ('KIT_WIREGUARD_CONFIG', 'ESIGNET_CAPTCHA_SITE_KEY', 'ESIGNET_CAPTCHA_SECRET_KEY'):
            self.assertIn(name + ': ${{ secrets.' + name + ' }}', text)
        self.assertNotRegex(text.split('      - name: Check inputs and report incomplete checks', 1)[1].split('        run: |\n', 1)[1], r'\$\{\{\s*(?:inputs|secrets)\.')

    def test_summary_reports_independent_failures_without_values_and_fails(self):
        text = WORKFLOW.read_text()
        script = textwrap.dedent(text.split('      - name: Check inputs and report incomplete checks', 1)[1].split('        run: |\n', 1)[1])
        config = json.loads((KIT / 'sandbox-kit.config.json').read_text())
        environment = next(iter(config['environments']))
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory) / 'summary'
            # Ignore this computer's AWS settings, so the identity check always finds no credentials.
            clean = {name: value for name, value in os.environ.items() if not name.startswith('AWS_')}
            env = dict(clean, AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull,
                       AWS_EC2_METADATA_DISABLED='true', KIT_ENVIRONMENT=environment, RUNNER_TEMP=directory,
                       GITHUB_STEP_SUMMARY=str(summary), GITHUB_REPOSITORY=config['github']['repository'],
                       GITHUB_REF='refs/heads/' + config['github'].get('branch', 'main'),
                       KIT_WIREGUARD_CONFIG='sensitive-invalid-wireguard', ESIGNET_CAPTCHA_SITE_KEY='sensitive-site',
                       ESIGNET_CAPTCHA_SECRET_KEY='')
            completed = subprocess.run(['bash', '-c', script], cwd=KIT, env=env,
                                       capture_output=True, text=True, timeout=15)
            self.assertNotEqual(completed.returncode, 0)
            result = summary.read_text()
            self.assertRegex(result, r'\| KIT_WIREGUARD_CONFIG \| failed \|')
            self.assertRegex(result, r'\| identity \| failed \| check_failed( NoCredentials)? \|')
            self.assertIn('does not authorize deployment', result)
            self.assertIn(result, completed.stdout)
            for secret in ('sensitive-invalid-wireguard', 'sensitive-site'):
                self.assertNotIn(secret, result + completed.stdout + completed.stderr)


if __name__ == '__main__':
    unittest.main()
