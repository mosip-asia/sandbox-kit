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

KIT = Path(__file__).resolve().parents[1]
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


@unittest.skipUnless(shutil.which('git'), 'git is required')
class Closure(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        root = Path(self.folder.name)
        self.repo, self.renders = root / 'config', root / 'renders'
        self.repo.mkdir(); self.renders.mkdir()
        git(self.repo, 'init', '-q')
        self.write_config({'application-default.properties': 'mosip.kernel.authmanager.url=http://authmanager.kernel\n'
                                                             'mosip.regproc.url=http://regproc-status.regproc\n'
                                                             'auth.server.validate.url=${mosip.kernel.authmanager.url}/v1/authmanager/authorize\n'})
        self.selection = load('hackathon')
        for c in module_components(self.selection):
            # Each fixture pod reads only objects its namespace receives, as real renders do.
            rows = self.selection['copies'].get(c['namespace'], [])
            refs = {'configmaps': [r.rsplit('/', 1)[1] for r in rows if r.startswith('ConfigMap/')][:1],
                    'secrets': [r.rsplit('/', 1)[1] for r in rows if r.startswith('Secret/')][:1]}
            (self.renders / ('mosip-%s.locked.yaml' % c['name'])).write_text(json.dumps(deployment(c['name'], **refs)) + '\n')
        self.dsf = dsf_releases()

    def tearDown(self):
        self.folder.cleanup()

    def write_config(self, files):
        for name, text in files.items():
            (self.repo / name).write_text(text)
        git(self.repo, 'add', '-A'); git(self.repo, 'commit', '-q', '-m', 'fixture', '--allow-empty')
        git(self.repo, 'tag', '-f', TAG)

    def test_properties_parse_continuations_and_resolve_defaults(self):
        props = parse_properties('a=1\n# c=2\nb=x \\\n  y\nc=${missing:http://d.e}/p\n')
        self.assertEqual(props['b'], 'x y')
        self.assertEqual(resolve(props['c'], props), 'http://d.e/p')
        self.assertEqual(resolve('${a}-${nope}', props), '1-${nope}')

    def test_clean_fixture_has_no_violations(self):
        self.write_config({'kernel-default.properties': 'x.url=${mosip.kernel.authmanager.url}/v1/authmanager\n'})
        result = closure(self.selection, self.repo, self.renders, self.dsf)
        self.assertEqual(result['violations'], [])
        self.assertIn(('keymanager', 'authmanager'), {tuple(e) for e in result['edges']})

    def test_reference_to_excluded_service_fails_unless_accepted(self):
        self.write_config({'kernel-default.properties': 'mosip.regproc.status.uri=${mosip.regproc.url}/v1/status\n'})
        result = closure(self.selection, self.repo, self.renders, self.dsf)
        self.assertTrue(any(v['check'] == 'service_url' and v['to'] == 'regproc-status' for v in result['violations']))
        accepted = copy.deepcopy(self.selection)
        accepted['accepted_references'].append({'from': '*', 'to': 'regproc-status', 'keys': ['mosip.regproc.status.uri'], 'why': 'fixture'})
        result = closure(accepted, self.repo, self.renders, self.dsf)
        self.assertFalse(any(v['check'] == 'service_url' for v in result['violations']))
        self.assertTrue(any(a['to'] == 'regproc-status' for a in result['accepted']))

    def test_global_uses_of_excluded_services_also_fail(self):
        self.write_config({'application-default.properties': 'mosip.regproc.url=http://regproc-status.regproc\n'
                                                             'regproc.use=${mosip.regproc.url}/v1/x\n'})
        result = closure(self.selection, self.repo, self.renders, self.dsf)
        self.assertTrue(any(v.get('scope') == 'global' and v['to'] == 'regproc-status' for v in result['violations']))

    def test_uncopied_rendered_reference_and_lost_producer_fail(self):
        (self.renders / 'mosip-keymanager.locked.yaml').write_text(json.dumps(deployment('keymanager', configmaps=['global', 'not-copied'])) + '\n')
        result = closure(self.selection, self.repo, self.renders, self.dsf)
        self.assertTrue(any(v['check'] == 'render_reference' and v['object'] == 'ConfigMap/not-copied' for v in result['violations']))
        broken = copy.deepcopy(self.selection)
        broken['producers']['ConfigMap/softhsm/softhsm-kernel-share'] = 'clamav'
        result = closure(broken, self.repo, self.renders, self.dsf)
        self.assertTrue(any(v['check'] == 'copy_producer' for v in result['violations']))

    def test_enabled_onboarder_module_needs_its_service(self):
        broken = copy.deepcopy(self.selection)
        broken['onboarder_modules']['print'] = True
        result = closure(broken, self.repo, self.renders, self.dsf)
        self.assertTrue(any(v['check'] == 'initializer' and v.get('module') == 'print' for v in result['violations']))

    def test_otp_group_turns_accepted_otp_references_into_kept_edges(self):
        self.write_config({'kernel-default.properties': 'otp.manager.api.generate=http://otpmanager.kernel/v1/otpmanager/otp/generate\n'})
        off = closure(self.selection, self.repo, self.renders, self.dsf)
        self.assertEqual(off['violations'], [])
        self.assertTrue(off['accepted'])
        on = copy.deepcopy(self.selection); on['optional_groups']['otp']['enabled'] = True
        for name in ['mock-smtp', 'otpmanager', 'notifier', 'ida-otp']:
            (self.renders / ('mosip-%s.locked.yaml' % name)).write_text(json.dumps(deployment(name, configmaps=['global'])) + '\n')
        result = closure(on, self.repo, self.renders, self.dsf)
        self.assertEqual(result['violations'], [])
        self.assertFalse(any(a['to'] == 'otpmanager' for a in result['accepted']))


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
