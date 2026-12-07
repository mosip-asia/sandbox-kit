"""The profile external compile follows the selection; the rdi-reference external compile stays byte-identical."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
CACHE = KIT / 'private/upstream-artifacts'

# Compiles the rdi-reference external inputs with whichever scripts tree it runs from and prints a digest.
DIGEST = textwrap.dedent('''
    import hashlib, json, sys, tarfile
    from pathlib import Path
    tree, kit, cache = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    sys.path[:0] = [str(tree / 'scripts/implementation'), str(tree / 'scripts/operations')]
    from build_external_inputs import compile_external
    from build_external_bootstrap import CAPTCHA_KEYS
    from build_reference_iam_contract import client_secret_names
    from collect_upstream_charts import yaml
    from kit_environments import reference
    lock = json.loads((kit / 'upstream-lock.json').read_bytes())
    chart = next(c for c in lock['charts'] if c['chart'] == 'keycloak-init')
    with tarfile.open(cache / chart['cache_filename']) as archive:
        names = client_secret_names(yaml(archive.extractfile('keycloak-init/values.yaml').read()), lock)
    credentials = {n: 'fixture-' + n + '-' * 40 for n in ['postgres_root_password', 'dbuser_password', 'keycloak_admin_password',
                   'keycloak_management_password', 'keycloak_database_password', 'keycloak_postgres_admin_password']}
    credentials['bootstrap'] = {'minio_root_user': 'fixture-user', 'minio_root_password': 'fixture-' * 8, 's3_pretext_value': '',
                                'captcha': dict.fromkeys(CAPTCHA_KEYS, '')}   # CAPTCHA is off for a selection profile: explicitly empty
    credentials['keycloak_client_secrets'] = {n: 'fixture-' + n + '-' * 40 for n in names}
    config = {'profile': 'rdi-reference', 'environment': 'sandboxkit', 'domain': 'sandboxkit.sandbox.fixture.invalid',
              'cluster_id': 'offline-fixture', 'workload_values': {}, 'offline_fixture': True}
    out = compile_external(config, credentials, {'installation-domain': config['domain']}, cache, lock)
    tuned = dict(config, workload_values={'kafka': {'resources.requests.cpu': '250m'}})
    tuned_out = compile_external(tuned, credentials, {'installation-domain': config['domain']}, cache, lock)
    digest = lambda value: hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()
    print(json.dumps({'default': digest(out), 'workload_values': digest(tuned_out), 'releases': len(out)}, sort_keys=True))
''')


@unittest.skipUnless(CACHE.is_dir(), 'locked chart cache required')
class ReferenceUnchanged(unittest.TestCase):
    def test_rdi_reference_external_compile_is_byte_identical_to_the_branch_base(self):
        base = subprocess.run(['git', '-C', str(KIT), 'merge-base', 'HEAD', 'origin/main'], capture_output=True, text=True)
        if base.returncode or not base.stdout.strip():
            self.skipTest('no merge base with origin/main')
        with tempfile.TemporaryDirectory() as folder:
            tree = Path(folder) / 'base'
            tree.mkdir()
            archive = subprocess.run(['git', '-C', str(KIT), 'archive', base.stdout.strip(), 'scripts', 'terraform/upstream',
                                      'terraform/profiles', 'sandbox-kit.config.json'], capture_output=True, check=True).stdout
            subprocess.run(['tar', '-x', '-C', str(tree)], input=archive, check=True)
            # Compare code against the same test configuration, not the deployment config stored in Git.
            (tree / 'sandbox-kit.config.json').write_bytes((KIT / 'sandbox-kit.config.json').read_bytes())
            script = Path(folder) / 'digest.py'
            script.write_text(DIGEST)
            run = lambda root: json.loads(subprocess.run([sys.executable, '-I', str(script), str(root), str(KIT), str(CACHE)],
                                                         capture_output=True, text=True, check=True, timeout=600).stdout)
            before, after = run(tree), run(KIT)
        self.assertEqual(before, after)
        self.assertEqual(after['releases'], 17)


@unittest.skipUnless(CACHE.is_dir(), 'locked chart cache required')
class ProfileExternal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from profile_render import offline_config, offline_external_credentials
        from profile_selection import load
        cls.lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
        cls.config = offline_config('hackathon-small')
        cls.credentials = offline_external_credentials(cls.lock, CACHE)
        cls.selection = load('hackathon')

    def compile(self, config=None, selection=None, global_data=None, size=None):
        from build_external_inputs import compile_external
        from profile_external_inputs import compile_profile_external
        config = config or self.config
        global_data = global_data or {'installation-domain': config['domain']}
        if selection is None and size is None:
            return compile_external(config, self.credentials, global_data, CACHE, self.lock)
        return compile_profile_external(config, self.credentials, global_data, CACHE, self.lock, selection, size)

    def test_only_selected_external_releases_are_compiled(self):
        from profile_external_inputs import external_releases
        out = self.compile()
        self.assertEqual(out, self.compile())
        self.assertEqual(set(out) - {'bootstrap', 'stubs', 'postgres-credential'}, {c['name'] for c in external_releases(self.selection)})
        for excluded in ('clamav', 'activemq', 'kafka-ui', 'landing-page', 'istio-addons-kafka'):
            self.assertNotIn(excluded, out)
        text = json.dumps(out)
        self.assertNotIn('sandboxkit', text)
        self.assertIn(self.config['domain'], text)

    def test_profile_external_module_installs_exactly_the_selection_in_upstream_order(self):
        import re
        from collect_upstream_charts import yaml
        from profile_external_inputs import external_releases
        source = (KIT / 'terraform/modules/profile-external/main.tf').read_text()
        order = re.findall(r'"([a-z0-9-]+)"', re.search(r'order\s*=\s*\[([^\]]*)\]', source).group(1))
        from build_external_inputs import SOURCE
        dsf = yaml((SOURCE / 'Helmsman/dsf/mosip-platform-java21/external-dsf.yaml').read_bytes())
        wanted = {c['name'] for c in external_releases(self.selection)}
        self.assertEqual(order, sorted(wanted, key=lambda name: (dsf['apps'][name]['priority'], name)))
        for name in order:
            self.assertIn('release           = "%s"' % name, source)

    def test_one_kafka_broker_and_trimmed_databases(self):
        out = self.compile(size='full')
        sets = out['kafka']['sets']
        for key in ('replicaCount', 'zookeeper.replicaCount', 'defaultReplicationFactor', 'offsetsTopicReplicationFactor', 'transactionStateLogReplicationFactor'):
            self.assertEqual(sets[key], '1', key)
        flags = {k.split('.')[1]: v for k, v in out['postgres-init']['sets'].items() if k.startswith('databases.') and k.endswith('.enabled')}
        import profile_selection
        self.assertEqual({db for db, on in flags.items() if on == 'true'}, set(profile_selection.kept_databases(self.selection)))
        self.assertEqual({db for db, on in flags.items() if on == 'false'}, {'mosip_digitalcard', 'mosip_hotlist', 'mosip_prereg', 'mosip_resident'})

    def test_bootstrap_has_configured_labels_and_the_stub_keys_config_server_reads(self):
        out = self.compile()
        key = lambda o: (o['kind'], o['metadata']['namespace'], o['metadata']['name'])
        objects = {key(o): o for o in out['bootstrap']['resources']}
        stubs = {key(o): o for o in out['stubs']['resources']}
        # The reference external-bootstrap module's exact six-object contract, so it is reused unchanged.
        self.assertEqual(set(objects), {('ConfigMap', 's3', 's3'), ('Secret', 's3', 's3'), ('Secret', 'captcha', 'mosip-captcha'),
                                        ('ConfigMap', 'landing-page', 'global'), ('ConfigMap', 'msg-gateways', 'msg-gateway'),
                                        ('Secret', 'msg-gateways', 'msg-gateway')})
        self.assertEqual(objects[('ConfigMap', 'landing-page', 'global')]['data']['installation-domain'], self.config['domain'])
        share = stubs[('ConfigMap', 'activemq', 'activemq-activemq-artemis-share')]
        self.assertEqual(set(share['data']), {'activemq-host', 'activemq-core-port'})
        self.assertEqual(set(stubs[('Secret', 'activemq', 'activemq-activemq-artemis')]['data']), {'artemis-password'})
        self.assertEqual({o['metadata']['labels']['sandbox-kit-environment'] for o in list(objects.values()) + list(stubs.values())}, {'hackathon-small-sandbox-kit'})

    def test_size_values_apply_to_external_releases(self):
        from profile_sizes import resolved
        values = resolved('hackathon')['sizes']['small']['workload_values']['kafka']
        out = self.compile(size='small')
        for key, value in values.items():
            self.assertEqual(out['kafka']['sets'][key], value)
        self.assertEqual(self.compile(size='full')['kafka']['sets']['resources.requests.memory'], '2500Mi')
        self.assertNotEqual(values['resources.requests.memory'], '2500Mi')

    def test_refuses_other_domains_unknown_profiles_and_invented_kafka_keys(self):
        with self.assertRaisesRegex(ValueError, 'configured domain'):
            self.compile(global_data={'installation-domain': 'other.example.invalid'})
        with self.assertRaisesRegex(ValueError, 'gated'):
            self.compile(dict(self.config, profile='other'))
        broken = copy.deepcopy(self.selection)
        broken['external_values']['kafka']['brandNewKey'] = '1'
        with self.assertRaisesRegex(ValueError, 'not invent new ones'):
            self.compile(selection=broken)


if __name__ == '__main__':
    unittest.main()
