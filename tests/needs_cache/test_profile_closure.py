"""The closure check fails on references to excluded components and accepts only reviewed ones."""
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from profile_closure import TAG, closure, parse_properties, resolve
from profile_selection import dsf_releases, load, module_components

CONFIG_REPO = Path(os.environ.get('KIT_MOSIP_CONFIG', KIT.parent / 'mosip-config'))
RENDERS = Path(os.environ.get('KIT_LOCKED_RENDERS', KIT.parent / 'mosip-sandbox-kit/private/kit-exclusion-render'))


def git(repo, *args):
    subprocess.run(['git', '-C', str(repo), *args], check=True, capture_output=True,
                   env=dict(os.environ, GIT_AUTHOR_NAME='fixture', GIT_AUTHOR_EMAIL='fixture@example.org',
                            GIT_COMMITTER_NAME='fixture', GIT_COMMITTER_EMAIL='fixture@example.org'))


def deployment(name, configmaps=(), secrets=()):
    env_from = [{'configMapRef': {'name': n}} for n in configmaps] + [{'secretRef': {'name': n}} for n in secrets]
    return {'apiVersion': 'apps/v1', 'kind': 'Deployment', 'metadata': {'name': name},
            'spec': {'template': {'spec': {'containers': [{'name': name, 'envFrom': env_from}]}}}}




@unittest.skipUnless((CONFIG_REPO / '.git').exists() and RENDERS.is_dir(), 'local pinned config clone and locked renders required')
class PinnedClosure(unittest.TestCase):
    def test_the_esignet_references_of_partner_management_are_accepted_only_by_name(self):
        from profile_closure import accepted
        selection = load('hackathon')
        row = {'from': 'pms-partner', 'to': 'esignet', 'key': 'mosip.pms.esignet.config-url'}
        self.assertIn('eSignet is an opt-in group', accepted(selection, row)['why'])
        for other in (dict(row, key='mosip.pms.esignet.something-new'), dict(row, **{'from': 'admin-service'})):
            self.assertIsNone(accepted(selection, other), other)

    def test_checked_in_selection_is_closed_at_the_pinned_tag(self):
        if subprocess.run(['git', '-C', str(CONFIG_REPO), 'rev-parse', '-q', '--verify', TAG + '^{commit}'], capture_output=True).returncode:
            self.skipTest('pinned tag not present locally')
        result = closure(load('hackathon'), CONFIG_REPO, RENDERS, dsf_releases())
        self.assertEqual(result['violations'], [])
        self.assertEqual(result['missing_renders'], [])
        self.assertEqual(result['missing_config_files'], [])
        # captcha was removed because nothing kept calls it; keep proving that.
        self.assertNotIn('captcha', result['inbound_callers'])
        self.assertNotIn('captcha', result['kept'])


if __name__ == '__main__':
    unittest.main()
