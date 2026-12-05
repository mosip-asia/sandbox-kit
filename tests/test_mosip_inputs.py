"""Application compilation binds versions, keeps IDA and retains credentials."""
import base64
import copy
import json
import hashlib
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import kit_environments as ke

REFERENCE = ke.reference()['id']
DOMAIN = ke.reference()['domain']
from build_mosip_inputs import compile_mosip, conf_secret_names, selection, sources


class MosipInputs(unittest.TestCase):
    @unittest.skipUnless(shutil.which('sha256sum'), 'SHA-256 CLI is required')
    def test_regclient_download_adapter_rejects_changed_native_startup(self):
        compiled = compile_mosip(*self.fixture())['regclient']['values']
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'configure.sh').write_text('touch unexpected-execution\n')
            result = subprocess.run(compiled['command'] + compiled['args'], cwd=root,
                                    capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((root / 'unexpected-execution').exists())

    def test_upstream_utility_bundles_keep_every_document(self):
        from collect_upstream_charts import yaml
        actual = json.loads((KIT / 'terraform/modules/mosip-applications/routing.json').read_text())
        by_identity = {(obj['kind'], obj['metadata']['namespace'], obj['metadata']['name']): obj
                       for obj in actual.values()}
        self.assertEqual(len(by_identity), len(actual))
        expected = {}
        for namespace, filename in [('keymanager', 'idle_timeout_envoyfilter.yaml'),
                                    ('admin', 'admin-proxy.yaml'),
                                    ('prereg', 'rate-control-envoyfilter.yaml')]:
            for raw in sources()['Helmsman/utils/' + filename].split(b'\n---'):
                if not raw.strip(): continue
                obj = yaml(raw)
                obj['metadata']['namespace'] = namespace
                identity = (obj['kind'], namespace, obj['metadata']['name'])
                expected[identity] = obj
        self.assertEqual(by_identity, expected)

    def test_shared_registration_volume_producer_precedes_consumers(self):
        source = (KIT / 'terraform/modules/mosip-applications/main.tf').read_text()
        blocks = re.findall(r'module "([^"]+)" \{(.*?)(?=\nmodule |\Z)', source, re.S)
        dependencies = {name: re.findall(r'module\.([a-z0-9_]+)',
                        re.search(r'depends_on\s*=\s*\[([^]]*)\]', body).group(1))
                        for name, body in blocks if re.search(r'depends_on\s*=', body)}
        def ancestors(name, seen=None):
            seen = set() if seen is None else seen
            self.assertNotIn(name, seen, 'Release dependency cycle')
            parents = dependencies.get(name, [])
            return set(parents).union(*(ancestors(parent, seen | {name}) for parent in parents))
        # Both native consumers mount the PVC owned by the group1 chart.
        for consumer in ('regproc_pktserver', 'regproc_landingzone'):
            self.assertIn('regproc_group1', ancestors(consumer))
        self.assertNotIn('regproc_pktserver', ancestors('regproc_group1'))

    def fixture(self):
        if not (KIT / 'private/upstream-artifacts').is_dir():
            self.skipTest('the locked chart cache is not present in this checkout')
        lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
        cache = KIT / 'private/upstream-artifacts'
        config = {'profile': 'rdi-reference', 'environment': 'sandboxkit',
                  'domain': 'sandboxkit.sandbox.fixture.invalid', 'cluster_id': 'offline-fixture',
                  'workload_values': {}, 'offline_fixture': True}
        credentials = {'conf_secrets': {name: 'F'*16 for name in conf_secret_names(lock, cache)},
                       'minio_root_user': 'fixture-user', 'minio_root_password': 'fixture-' * 8}
        credentials['conf_secrets']['mosip-ida-kyc-token-secret'] = base64.b64encode(b'F'*32).decode()
        credentials['conf_secrets']['mosip-partner-crypto-p12-password']='fixture-'*8
        return config, credentials, cache, lock

    def test_all_reference_apps_have_one_owned_input_and_retain_credentials(self):
        args = self.fixture()
        first = compile_mosip(*args)
        self.assertEqual(first, compile_mosip(*args))
        self.assertEqual(set(first), set(selection()))
        self.assertIn('digitalcard', first)
        self.assertIn('ida-auth', first)
        resident_oidc = [row for row in first['config-server']['values']['extraEnvVars']
                         if row['name'] == 'SPRING_CLOUD_CONFIG_SERVER_OVERRIDES_RESIDENT_OIDC_CLIENTID']
        self.assertEqual(resident_oidc, [{'name': 'SPRING_CLOUD_CONFIG_SERVER_OVERRIDES_RESIDENT_OIDC_CLIENTID',
                                         'enabled': True, 'value': ''}])
        issuer = [row for row in first['config-server']['values']['extraEnvVars']
                  if row['name'] == 'SPRING_CLOUD_CONFIG_SERVER_OVERRIDES_AUTH_SERVER_ADMIN_ISSUER_URI']
        self.assertEqual(issuer, [{'name': 'SPRING_CLOUD_CONFIG_SERVER_OVERRIDES_AUTH_SERVER_ADMIN_ISSUER_URI',
                                   'enabled': True,
                                   'value': 'https://iam.sandboxkit.sandbox.fixture.invalid/auth/realms/'}])
        self.assertFalse(any('esignet' in name for name in first))
        self.assertEqual(first['conf-secrets']['data'], args[1]['conf_secrets'])
        self.assertEqual(len(first['masterdata-loader']['sets']['mosipDataGithubBranch']), 40)
        self.assertEqual(first['regclient']['sets']['job.image.repository'], 'docker.io/mosipid/regclient-keystore')
        self.assertRegex(first['regclient']['sets']['job.image.tag'], r'^1\.0\.0@sha256:[0-9a-f]{64}$')
        self.assertEqual(first['partner-onboarder']['sets']['onboarding.secrets.s3.s3-user-secret'], args[1]['minio_root_password'])
        # IDA certificates must be uploaded on every fresh deployment.
        self.assertEqual(first['partner-onboarder']['sets']['onboarding.modules[0].name'], 'ida')
        self.assertIs(first['partner-onboarder']['sets']['onboarding.modules[0].enabled'], True)

    @unittest.skipUnless(shutil.which('terraform'), 'Terraform is required for the cross-language guard check')
    def test_terraform_guard_accepts_native_formats_and_rejects_invalid_inputs(self):
        config, credentials, cache, lock = self.fixture()
        compiled = compile_mosip(config, credentials, cache, lock)['conf-secrets']
        source = (KIT / 'terraform/modules/mosip-applications/main.tf').read_text()
        block = source.split('resource "kubernetes_secret_v1" "conf"', 1)[1].split('module "config_copies"', 1)[0]
        expression = re.search(r'condition\s*=\s*(.*?)\n\s*error_message', block, re.S).group(1)
        chart = next(c for c in lock['charts'] if any(u['layer']=='mosip' and u['release']=='conf-secrets' for u in c['uses']))
        cases = [('native', compiled, True)]
        for name, value in [('hub-secret-encryption-key', 'F'*32), ('mosip-ida-kyc-token-secret', 'invalid-base64'), ('mosip-partner-crypto-p12-password', 'short')]:
            bad = copy.deepcopy(compiled); bad['data'][name] = value; cases.append((name, bad, False))
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root/'main.tf').write_text('variable "inputs" {}\nvariable "chart_paths" {}\nlocals {\nretained = jsondecode(file(var.inputs["conf-secrets"].path)).data\nconf_chart = '+json.dumps({'sha256':chart['sha256']})+'\nvalidation = '+expression+'\n}\n')
            for name, payload, expected in cases:
                with self.subTest(case=name):
                    path = root/'input.json'; path.write_text(json.dumps(payload))
                    variables = {'inputs':{'conf-secrets':{'path':str(path),'sha256':hashlib.sha256(path.read_bytes()).hexdigest()}},'chart_paths':{'conf-secrets':str(cache/chart['cache_filename'])}}
                    (root/'input.tfvars.json').write_text(json.dumps(variables))
                    result = subprocess.run(['terraform','-chdir='+str(root),'console','-var-file=input.tfvars.json'],input=b'local.validation\n',capture_output=True,timeout=30)
                    self.assertEqual(result.returncode,0,result.stderr.decode())
                    self.assertEqual(result.stdout.strip(),b'true' if expected else b'false')

    def test_compute_and_startup_overrides_reach_the_selected_application(self):
        args = list(self.fixture())
        args[0]['workload_values'] = {'digitalcard': {'resources.requests.cpu': '650m', 'startupProbe.failureThreshold': 45}}
        result = compile_mosip(*args)
        self.assertEqual(result['digitalcard']['sets']['resources.requests.cpu'], '650m')
        self.assertEqual(result['digitalcard']['sets']['startupProbe.failureThreshold'], 45)
        self.assertNotIn('resources.requests.cpu', result['ida-auth']['sets'])

    def test_source_encryption_key_and_double_base64_sizes_are_enforced(self):
        for name,value in [('hub-secret-encryption-key','x'*64),
                           ('mosip-resident-request-credential-encryption-key','x'*32),
                           ('mosip-ida-kyc-token-secret',base64.b64encode(b'x'*48).decode()),
                           ('ida-websub-authtype-callback-secret','not_alphanumeric!')]:
            args=list(self.fixture());args[1]['conf_secrets'][name]=value
            with self.subTest(name=name),self.assertRaises(ValueError):compile_mosip(*args)

    def test_missing_retained_secret_and_chart_version_drift_reject(self):
        args = list(self.fixture())
        args[1]['conf_secrets'].pop(next(iter(args[1]['conf_secrets'])))
        with self.assertRaises(ValueError): compile_mosip(*args)
        args = list(self.fixture())
        bad = copy.deepcopy(args[3])
        next(c for c in bad['charts'] if c['chart'] == 'digitalcard')['version'] = 'wrong'
        args[3] = bad
        with self.assertRaises(ValueError): compile_mosip(*args)

    def test_every_pinned_hook_has_an_owner_and_shared_namespaces_are_not_duplicated(self):
        source = (KIT / 'terraform/modules/mosip-applications/main.tf').read_text()
        self.assertIn('module "config_copies"', source)
        self.assertIn('module "common_copies"', source)
        self.assertIn('module "resident_copies"', source)
        self.assertIn('module "onboarder_copies"', source)
        self.assertIn('kubernetes_manifest" "routing', source)
        self.assertIn('module.kernel_keygen', source)
        self.assertIn('module.ida_keygen', source)
        self.assertIn('module.regproc_salt', source)
        self.assertEqual(len(sources()), 12)


if __name__ == '__main__': unittest.main()
