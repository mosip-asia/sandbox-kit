"""Optional eSignet composition, native renders and lifecycle safety."""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import shutil
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(KIT / 'scripts/implementation'), str(KIT / 'scripts/operations')]
import kit_environments as ke

REFERENCE = ke.reference()['id']
DOMAIN = ke.reference()['domain']
from build_esignet_inputs import compile_esignet, sources, SERVICES, INITIALIZERS, extended_lock
from esignet_contract import capability, scope, assert_configuration
from esignet_lifecycle import protect_retained, protect_initializers, is_disable_delete, initialization_handoff
from reference_runtime import assert_plan
from pin_manifest_images import pin_images, prepare_bootstrap, prepare_esignet_retention, prepare_esignet_namespace
from render_reference_charts import documents
from verify_effective_manifests import inspect


def fixture():
    config = {'profile': 'rdi-reference', 'environment': 'sandboxkit',
              'domain': 'sandboxkit.sandbox.fixture.invalid', 'cluster_id': 'offline-fixture',
              'offline_fixture': True, 'workload_values': {}, 'capabilities': {'esignet': {'enabled': True}}}
    credentials = {'redis_password': 'F'*32, 'db_user_password': 'F'*32, 'hsm_pin': '12345678',
                   'minio_root_user': 'fixture', 'minio_root_password': 'F'*32,
                   'application_properties': {k: 'fixture' for k in ['mosip.esignet.misp.key', 'mosip.ida.client.secret',
                                                                   'esignet.captcha.site.key', 'esignet.captcha.secret.key']}}
    return config, credentials, json.loads((KIT / 'upstream-lock.json').read_bytes()), json.loads((KIT / 'terraform/esignet-lock.json').read_bytes()), KIT / 'private/upstream-artifacts'


class Capability(unittest.TestCase):
    def test_existing_configs_remain_off_and_invalid_settings_fail(self):
        self.assertFalse(capability({}))
        for value in [True, 'true', {'enabled': 'false'}, {'enabled': True, 'backend': 'mock'}]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                capability({'capabilities': {'esignet': value}})
        with self.assertRaises(ValueError):
            scope({'esignet': {'deployment': True, 'integration': True, 'backend': 'mock', 'domain': 'test.invalid'}})

    def test_disabled_needs_no_addon_artifacts_and_preserves_baseline(self):
        c, _, b, _, _ = fixture(); c['capabilities']['esignet']['enabled'] = False
        result = compile_esignet(c, {}, b, {}, Path('/missing'))
        self.assertEqual(result, {'enabled': False, 'inputs': {}, 'retained': {}, 'lock': b})

    def test_source_manifest_is_exact_and_versioned(self):
        _, _, b, s, _ = fixture()
        self.assertEqual(s['baseline_lock_sha256'], hashlib.sha256((KIT / 'upstream-lock.json').read_bytes()).hexdigest())
        self.assertEqual(len(sources(s)), 22)
        broken = copy.deepcopy(s); broken['source_manifest_sha256'] = '0'*64
        with self.assertRaises(ValueError): sources(broken)

    def test_domain_configuration_must_match_the_extended_lock(self):
        c, _, b, s, _ = fixture()
        lock = extended_lock(b, s, c, s['images'])
        self.assertTrue(assert_configuration(c, lock))
        c['domain'] = 'other.invalid'
        with self.assertRaises(ValueError): assert_configuration(c, lock)

    def test_extended_lock_preserves_all_existing_packages_and_sources(self):
        c, _, b, s, _ = fixture(); before = copy.deepcopy(b)
        result = extended_lock(b, s, c, s['images'])
        self.assertEqual(b, before)
        for old in b['charts']:
            new, = [r for r in result['charts'] if r['sha256'] == old['sha256']]
            for key in old:
                if key != 'uses': self.assertEqual(old[key], new[key])
            self.assertTrue(all(u in new['uses'] for u in old['uses']))
        self.assertEqual(result['resolved_config_data_sources'][:-1], b['resolved_config_data_sources'])
        self.assertEqual(len([r for r in result['resolved_config_data_sources'] if r['purpose'].startswith('schema:')]), 15)


class Lifecycle(unittest.TestCase):
    def change(self, address, kind, actions, before=None):
        return {'address': address, 'type': kind, 'mode': 'managed',
                'change': {'actions': actions, 'before': before or {}, 'after': {}}}

    def test_disable_can_only_delete_exact_workload_owners(self):
        row = self.change('module.esignet[0].module.backend[0].helm_release.application', 'helm_release', ['delete'],
                          {'name': 'esignet', 'namespace': 'esignet'})
        plan = {'variables': {'configuration': {'value': {'capabilities': {'esignet': {'enabled': False}}}}}, 'resource_changes': [row]}
        self.assertTrue(is_disable_delete(plan, row))
        self.assertEqual(assert_plan(plan, [row['address']]), {'owners': 1, 'disposal': False})
        for wrong in [{'name': 'keycloak', 'namespace': 'keycloak'}, {'name': 'esignet', 'namespace': 'other'}]:
            row['change']['before'] = wrong
            with self.assertRaises(ValueError): assert_plan(plan, [row['address']])
        row['change']['before'] = {'name': 'esignet', 'namespace': 'esignet'}
        plan['variables'] = {}
        with self.assertRaises(ValueError): assert_plan(plan, [row['address']])

    def test_retained_data_cannot_be_deleted_replaced_or_silently_rotated(self):
        for kind in ['kubernetes_namespace_v1', 'kubernetes_secret_v1', 'kubernetes_persistent_volume_claim_v1']:
            for actions in [['delete'], ['delete', 'create']]:
                row = self.change('module.esignet[0].'+kind+'.retained', kind, actions)
                with self.subTest(kind=kind, actions=actions), self.assertRaises(ValueError):
                    protect_retained({'resource_changes': [row]})
        row = self.change('module.esignet[0].kubernetes_secret_v1.signing_pin', 'kubernetes_secret_v1', ['update'])
        with self.assertRaises(ValueError): protect_retained({'resource_changes': [row]})

    def test_initializers_require_an_isolated_receipt_protected_create(self):
        row = self.change('module.esignet_initializers["database"].module.release.helm_release.application', 'helm_release', ['create'])
        plan = {'resource_changes': [row]}
        with self.assertRaises(ValueError): protect_initializers(plan)
        with patch.dict(os.environ, {'KIT_ESIGNET_INITIALIZATION': 'database'}):
            protect_initializers(plan)
            row['change']['actions'] = ['update']
            with self.assertRaises(ValueError): protect_initializers(plan)
            row['change']['actions'] = ['create']
            plan['resource_changes'].append(self.change('module.applications.test', 'helm_release', ['update']))
            with self.assertRaises(ValueError): protect_initializers(plan)

    def test_services_handoff_requires_independent_schema_and_iam_checks(self):
        c, _, b, s, _ = fixture(); l = extended_lock(b, s, c, s['images']); raw = json.dumps(l).encode()
        schema = {'status': 'verified', 'environment': REFERENCE, 'database': 'mosip_esignet', 'source_commit': '4a1055b70c9c1c0ec764b92c9a02d38778d5f509'}
        iam = {'status': 'verified', 'environment': REFERENCE, 'esignet_clients_verified': True}
        self.assertEqual(initialization_handoff(REFERENCE, raw, schema, iam)['lock_sha256'], hashlib.sha256(raw).hexdigest())
        schema['source_commit'] = '0'*40
        with self.assertRaises(ValueError): initialization_handoff(REFERENCE, raw, schema, iam)


@unittest.skipUnless((KIT / 'private/upstream-artifacts/bf19d2868f569049ff8910d21455d38c833423ab8b288dbd7f39d82cd78f6069.tgz').exists(),
                     'Native pinned eSignet packages must be collected first')
class NativeCompilation(unittest.TestCase):
    def test_private_preparation_preserves_baseline_and_reuses_seed(self):
        from prepare_esignet_environment import prepare
        from test_mosip_inputs import MosipInputs
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve(); inputs = root/'inputs'; inputs.mkdir(mode=0o700)
            secrets_dir = inputs/'credentials'; secrets_dir.mkdir(mode=0o700)
            configuration = {'environment_id': 'sandboxkit', 'dns_suffix': 'sandbox.fixture.invalid', 'profile': 'rdi-reference',
                             'environment_vms': {'unchanged': {'count': 11}}, 'shared_base_id': 'fixture',
                             'shared_vms': {}, 'shared_inventory_complete': False, 'tags': {}, 'workload_settings': {}}
            def put(path, value): path.write_text(json.dumps(value)); path.chmod(0o600)
            put(inputs/'terraform-configuration.json', configuration)
            put(secrets_dir/'mosip.json', MosipInputs().fixture()[1])
            put(secrets_dir/'external.json', {'dbuser_password': 'F'*48, 'keycloak_client_secrets': {'mosip_ida_client_secret': 'F'*48}})
            put(secrets_dir/'main.json', {'keycloak_admin_user': 'fixture', 'keycloak_admin_password': 'F'*48})
            baseline = root/'baseline.json'
            apps = {'inputs': {'config-server': {'path': 'original', 'sha256': 'a'*64},
                               'artifactory': {'path': 'original', 'sha256': 'a'*64}, 'ida-auth': {'path': 'untouched', 'sha256': 'b'*64}},
                    'lock_path': str(KIT/'upstream-lock.json'), 'kubeconfig_path': 'test-only-unavailable'}
            put(baseline, {'configuration': configuration, 'applications': apps})
            original = baseline.read_bytes(); output = root/'first'
            result = prepare(inputs, baseline, output, fixture()[4])
            self.assertFalse(result['services_inputs_complete']); self.assertFalse(result['approved']); self.assertFalse(result['cloud_calls'])
            self.assertEqual(baseline.read_bytes(), original)
            candidate = json.loads((output/'integration.candidate.tfvars.json').read_bytes())
            self.assertEqual(candidate['configuration']['environment_vms'], configuration['environment_vms'])
            self.assertEqual(candidate['applications']['inputs']['ida-auth'], apps['inputs']['ida-auth'])
            self.assertEqual(candidate['applications']['lock_path'], apps['lock_path'])
            again = root/'second'; prepare(inputs, baseline, again, fixture()[4], output/'credentials.json')
            self.assertEqual(json.loads((again/'credentials.json').read_bytes()), json.loads((output/'credentials.json').read_bytes()))
            handoff = {'status': 'verified', 'environment': REFERENCE, 'database': 'mosip_esignet', 'backend': 'ida',
                       'iam_verified': True, 'lock_sha256': hashlib.sha256((output/'extended-lock.json').read_bytes()).hexdigest(),
                       'misp': {'status': 'verified', 'partner_id': 'mpartner-default-esignet', 'secret_uid': 'retained',
                                'temporary_iam_user_absent': True, 'key_sha256': 'a'*64, 'certificate_sha256': 'b'*64}}
            put(root/'handoff.json', handoff)
            final = root/'licensed'
            prepare(inputs, baseline, final, fixture()[4], output/'credentials.json', initialization=root/'handoff.json')
            final_vars = json.loads((final/'services.candidate.tfvars.json').read_bytes())
            final_input = json.loads((final/'esignet.json').read_bytes())
            self.assertEqual(final_input['values']['podAnnotations']['sandbox-kit/licensing-sha256'], final_vars['esignet']['initialization']['sha256'])
            with self.assertRaises(ValueError): prepare(inputs, baseline, output, fixture()[4])

    def test_preparation_never_invents_missing_live_partner_or_captcha_values(self):
        args = list(fixture())
        args[1]['application_properties'] = {'mosip.ida.client.secret': 'retained-existing-ida-secret'}
        result = compile_esignet(*args, preparation=True)
        self.assertFalse(result['retained']['services_ready'])
        self.assertEqual(set(result['retained']['pending_properties']),
                         {'mosip.esignet.misp.key', 'esignet.captcha.site.key', 'esignet.captcha.secret.key'})
        properties = json.loads(result['retained']['application']['SPRING_APPLICATION_JSON'])
        self.assertNotIn('mosip.esignet.misp.key', properties)
        with self.assertRaises(ValueError): compile_esignet(*args)
    @unittest.skipUnless(shutil.which('sha256sum'), 'SHA-256 CLI required')
    def test_schema_adapter_changes_only_the_verified_database_comment(self):
        repository = KIT / 'private/upstream-artifacts/esignet-4a1055b70c9c1c0ec764b92c9a02d38778d5f509.git'
        if not repository.exists(): self.skipTest('Pinned eSignet schema Git objects required')
        raw = subprocess.check_output(['git', '--git-dir='+str(repository), 'show',
            '4a1055b70c9c1c0ec764b92c9a02d38778d5f509:db_scripts/mosip_esignet/db.sql'])
        launcher = (KIT / 'scripts/operations/locked_source_launcher.sh').read_text()
        start = launcher.index('    if test "$DB_SCRIPTS_DIR" = mosip_esignet; then')
        adapter = 'set -eu\n' + launcher[start:launcher.index('\n    fi', start)+len('\n    fi')] + '\n'
        env = dict(os.environ, DB_SCRIPTS_DIR='mosip_esignet', KIT_SOURCE_REPOSITORY='https://github.com/mosip/esignet',
                   KIT_SOURCE_COMMIT='4a1055b70c9c1c0ec764b92c9a02d38778d5f509')
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/'db.sql'; path.write_bytes(raw)
            subprocess.run(['sh', '-c', adapter], cwd=folder, env=env, check=True, capture_output=True)
            self.assertEqual(path.read_bytes(), raw.replace(b'COMMENT ON DATABASE mosip_idp IS ', b'COMMENT ON DATABASE mosip_esignet IS '))
            damaged = raw+b'-- changed source\n'; path.write_bytes(damaged)
            result = subprocess.run(['sh', '-c', adapter], cwd=folder, env=env, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(path.read_bytes(), damaged)

    def test_independent_schema_contract_matches_the_retained_git_objects(self):
        from build_reference_schema_contracts import derive
        if not list(fixture()[4].glob('*-4a1055b70c9c1c0ec764b92c9a02d38778d5f509.git')):
            self.skipTest('Pinned eSignet schema Git objects required')
        source = {'purpose': 'schema:mosip_esignet', 'repository': 'https://github.com/mosip/esignet',
                  'status': 'resolved', 'commit': '4a1055b70c9c1c0ec764b92c9a02d38778d5f509'}
        derived = derive({'resolved_config_data_sources': [source]}, fixture()[4], esignet=True)['mosip_esignet']
        self.assertEqual(derived, json.loads((KIT / 'terraform/upstream/infra-esignet/schema-contract.json').read_bytes()))
        self.assertEqual(len(derived['tables']), 7)

    def test_both_profiles_have_the_same_reusable_capability_and_retained_secrets(self):
        args = list(fixture()); first = compile_esignet(*args)
        self.assertEqual(first, compile_esignet(*args))
        args[0]['profile'] = 'hackathon'; second = compile_esignet(*args)
        self.assertEqual(first['inputs'], second['inputs'])
        self.assertEqual(set(first['inputs']), set(SERVICES + INITIALIZERS))
        props = json.loads(first['retained']['application']['SPRING_APPLICATION_JSON'])
        self.assertEqual(props['mosip.esignet.integration.authenticator'], 'IdaAuthenticatorImpl')
        self.assertEqual(props['mosip.esignet.captcha.required'], 'send-otp,pwd')
        self.assertNotIn('signup', first['inputs'])
        self.assertEqual(first['inputs']['esignet-partner-onboarder']['values']['onboarding']['configmaps']['s3']['s3-bucket-name'], 'onboarder')

    def test_missing_credentials_and_backend_override_fail(self):
        args = list(fixture()); args[1]['application_properties']['mosip.esignet.integration.authenticator'] = 'MockAuthenticator'
        with self.assertRaises(ValueError): compile_esignet(*args)
        args = list(fixture()); del args[1]['hsm_pin']
        with self.assertRaises(ValueError): compile_esignet(*args)

    def test_shared_config_server_and_artifact_integration_pass_effective_checks(self):
        from test_mosip_inputs import MosipInputs
        from build_mosip_inputs import compile_mosip
        helm = KIT / 'private/2.8-platform-prerequisites/helm'
        if not helm.exists(): self.skipTest('Pinned Helm binary required')
        lock = compile_esignet(*fixture())['lock']
        config, credentials, cache, _ = MosipInputs().fixture()
        config['capabilities'] = {'esignet': {'enabled': True}}
        compiled = compile_mosip(config, credentials, cache, lock)
        launcher = (KIT / 'scripts/operations/locked_source_launcher.sh').read_text()
        with tempfile.TemporaryDirectory() as folder:
            for name in ['config-server', 'artifactory']:
                row, = [r for r in lock['charts'] if any(u['layer'] == 'mosip' and u['release'] == name for u in r['uses'])]
                value = compiled[name]; path = Path(folder)/'values.json'; path.write_text(json.dumps(value['values']))
                command = [str(helm), 'template', name, str(cache/row['cache_filename']), '--namespace', name, '-f', str(path)]
                for k, v in value['sets'].items(): command += ['--set-json', k+'='+json.dumps(v)]
                docs = documents(subprocess.run(command, capture_output=True, timeout=30, check=True).stdout)
                if name == 'config-server':
                    container = next(d for d in docs if d['kind'] == 'Deployment')['spec']['template']['spec']['containers'][0]
                    host, = [e for e in container['env'] if e['name'] == 'SPRING_CLOUD_CONFIG_SERVER_OVERRIDES_MOSIP_ESIGNET_HOST']
                    self.assertEqual(host.get('value'), 'esignet.' + config['domain'])
                    self.assertNotIn('valueFrom', host)
                else:
                    from esignet_lifecycle import WRAPPER_KEY, WRAPPER_URL
                    share = next(d for d in docs if d['kind'] == 'ConfigMap' and d['metadata']['name'] == 'artifactory-share')
                    self.assertEqual(share['data'][WRAPPER_KEY], WRAPPER_URL)
                pin_images(docs, lock); prepare_bootstrap(docs, lock, launcher)
                self.assertEqual(inspect(docs, lock), [], name)
    def test_native_manifests_pin_all_images_and_preserve_owner_boundaries(self):
        helm = KIT / 'private/2.8-platform-prerequisites/helm'
        if not helm.exists(): self.skipTest('Pinned Helm binary required')
        args = fixture(); result = compile_esignet(*args); lock = result['lock']
        launcher = (KIT / 'scripts/operations/locked_source_launcher.sh').read_text()
        all_docs = {}
        with tempfile.TemporaryDirectory() as folder:
            for row in args[3]['charts']:
                name = row['release']; compiled = result['inputs'][name]
                path = Path(folder) / 'values.json'; path.write_text(json.dumps(compiled['values']))
                command = [str(helm), 'template', name, str(args[4] / row['cache_filename']), '--namespace', 'esignet', '-f', str(path)]
                for k, v in compiled['sets'].items(): command += ['--set', k+'='+str(v).replace(',', r'\,')]
                native = subprocess.run(command, capture_output=True, timeout=30, check=True).stdout
                docs = documents(native)
                prepare_esignet_namespace(docs, lock)
                pin_images(docs, lock); prepare_bootstrap(docs, lock, launcher); prepare_esignet_retention(docs, lock)
                self.assertEqual(inspect(docs, lock), [], name)
                all_docs[name] = docs
        self.assertFalse(any(d['kind'] in ['Role', 'RoleBinding'] for d in all_docs['esignet-partner-onboarder']))
        partner_job = next(d for d in all_docs['esignet-partner-onboarder'] if d['kind'] == 'Job')
        partner_env = partner_job['spec']['template']['spec']['containers'][0]['env']
        external, = [e for e in partner_env if e['name'] == 'mosip-api-host']
        self.assertEqual(external['value'], 'esignet.sandboxkit.sandbox.fixture.invalid')
        backend = next(d for d in all_docs['esignet'] if d['kind'] == 'Deployment')
        env = backend['spec']['template']['spec']['containers'][0]['env']
        misp, = [e for e in env if e['name'] == 'MOSIP_ESIGNET_MISP_KEY']
        self.assertEqual(misp['valueFrom']['secretKeyRef'], {'name': 'esignet-misp-onboarder-key', 'key': 'mosip-esignet-misp-key'})
        pin, = [e for e in env if e['name'] == 'SOFTHSM_ESIGNET_SECURITY_PIN']
        self.assertEqual(pin['valueFrom']['secretKeyRef'], {'name': 'softhsm-esignet', 'key': 'security-pin'})
        validation, = [e for e in env if e['name'] == 'MOSIP_KERNEL_KEYMANAGER_SERVICE_VALIDATE_URL']
        self.assertEqual(validation['value'], 'http://keymanager.keymanager/v1/keymanager/validate')
        hostname, = [e for e in env if e['name'] == 'MOSIP_HOSTNAME']
        self.assertEqual(hostname['value'], 'api-internal.sandboxkit.sandbox.fixture.invalid/v1')
        ui = next(d for d in all_docs['oidc-ui'] if d['kind'] == 'Deployment')
        ui_env = ui['spec']['template']['spec']['containers'][0]['env']
        artifact, = [e for e in ui_env if e['name'] == 'artifactory_url_env']
        self.assertEqual(artifact['value'], 'http://artifactory.artifactory')
        ui_config = next(d for d in all_docs['oidc-ui'] if d['kind'] == 'ConfigMap' and d['metadata']['name'] == 'oidc-ui')
        self.assertEqual(ui_config['data']['OIDC_UI_PUBLIC_URL'], '')
        self.assertFalse(any(d['kind'] in ['Secret', 'PersistentVolumeClaim'] for d in all_docs['softhsm-esignet']))
        self.assertFalse(any(d['kind'] == 'VirtualService' for n in ['esignet', 'oidc-ui'] for d in all_docs[n]))
        jobs = [d for d in all_docs['postgres-init-esignet'] if d['kind'] == 'Job']
        self.assertEqual(len(jobs), 1)
        env = {r['name']: r.get('value') for r in jobs[0]['spec']['template']['spec']['containers'][0]['env']}
        self.assertEqual(env['DB_SCRIPTS_DIR'], 'mosip_esignet')
        self.assertEqual(env['DEFAULT_DB_NAME'], 'postgres')
        from esignet_capacity import database_job_resources
        self.assertEqual(jobs[0]['spec']['template']['spec']['containers'][0]['resources'], database_job_resources())
        self.assertEqual(jobs[0]['spec']['template']['metadata']['labels']['sidecar.istio.io/inject'], 'false')
        self.assertFalse(any(d['kind'] == 'Secret' and d['metadata']['name'] == 'db-common-secrets'
                             for d in all_docs['postgres-init-esignet']))
        database_env = jobs[0]['spec']['template']['spec']['containers'][0]['env']
        self.assertEqual(next(e for e in database_env if e['name'] == 'DBUSER_PWD')['valueFrom']['secretKeyRef'],
                         {'name': 'db-common-secrets', 'key': 'db-dbuser-password'})
        self.assertEqual(len([d for d in all_docs['esignet-partner-onboarder'] if d['kind'] == 'Job']), 1)
        onboarder = all_docs['esignet-partner-onboarder']
        copied_secrets = {'s3', 'keycloak', 'keycloak-client-secrets'}
        self.assertFalse(any(d['kind'] == 'Secret' and d['metadata']['name'] in copied_secrets for d in onboarder))
        job = next(d for d in onboarder if d['kind'] == 'Job')
        self.assertEqual(job['spec']['template']['metadata']['annotations']['sidecar.istio.io/inject'], 'false')
        refs = {e['secretRef']['name'] for e in job['spec']['template']['spec']['containers'][0]['envFrom'] if 'secretRef' in e}
        self.assertTrue(copied_secrets.issubset(refs))

    def database_secret_fixture(self):
        lock = {'esignet': {'deployment': True, 'integration': True, 'backend': 'ida', 'domain': 'example.invalid'}}
        job = {'kind': 'Job', 'metadata': {'name': 'db-esignet-init-job', 'namespace': 'esignet'},
               'spec': {'template': {'spec': {'containers': [{'name': 'postgres-init',
                   'image': 'docker.io/mosipid/postgres-init@sha256:'+'f'*64,
                   'env': [{'name': 'DBUSER_PWD', 'valueFrom': {'secretKeyRef': {
                       'name': 'db-common-secrets', 'key': 'db-dbuser-password'}}}]}]}}}}
        secret = {'kind': 'Secret', 'metadata': {'name': 'db-common-secrets', 'namespace': 'esignet'},
                  'type': 'Opaque', 'data': {'db-dbuser-password': 'Zml4dHVyZQ=='}}
        return lock, job, secret

    def test_database_retention_preserves_other_namespaces_and_requires_native_job(self):
        lock, job, secret = self.database_secret_fixture()
        other = copy.deepcopy(secret); other['metadata']['namespace'] = 'postgres'
        docs = [job, secret, other]
        prepare_esignet_retention(docs, lock)
        self.assertEqual(docs, [job, other])
        prepare_esignet_retention(docs, lock)
        self.assertEqual(docs, [job, other])
        docs = [secret]
        prepare_esignet_retention(docs, lock)
        self.assertEqual(docs, [secret])

    def test_changed_database_secret_or_native_reference_is_not_silently_removed(self):
        for mutation in ('extra_key', 'string_data', 'wrong_type', 'invalid_encoding', 'wrong_reference', 'duplicate'):
            lock, job, secret = self.database_secret_fixture(); docs = [job, secret]
            if mutation == 'extra_key': secret['data']['unexpected'] = 'Zml4dHVyZQ=='
            if mutation == 'string_data': secret['stringData'] = {'extra': 'fixture'}
            if mutation == 'wrong_type': secret['type'] = 'kubernetes.io/service-account-token'
            if mutation == 'invalid_encoding': secret['data']['db-dbuser-password'] = '!!!'
            if mutation == 'wrong_reference': job['spec']['template']['spec']['containers'][0]['env'][0]['valueFrom']['secretKeyRef']['name'] = 'another-secret'
            if mutation == 'duplicate': docs.append(copy.deepcopy(secret))
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                prepare_esignet_retention(docs, lock)
            self.assertIn(secret, docs)

    def test_capability_does_not_admit_esignet_in_arbitrary_workloads(self):
        c, _, b, s, _ = fixture(); l = extended_lock(b, s, c, s['images'])
        doc = {'apiVersion': 'v1', 'kind': 'ConfigMap', 'metadata': {'name': 'unrelated', 'namespace': 'admin'},
               'data': {'url': 'https://esignet.'+c['domain']}}
        self.assertTrue(inspect([doc], l))


if __name__ == '__main__':
    unittest.main()
