"""The generated reference platform review has the same bound files and bootstrap sections as the retained one."""
import datetime
import json
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import compile_reference_inputs as cri
import kit_machines as km
import kit_environments as ke

REFERENCE = ke.reference()['id']
import reference_credentials as rc
import reference_template as rt

RETAINED = KIT / 'private/2026-10-24-convergence/platform-plan/stage.json'
CREDENTIALS = KIT / 'private/production-inputs/credentials'
CACHE = KIT / 'private/upstream-artifacts'
ORPHANS = {'derived-iam-contract.json', 'derived-schema-contracts.json', 'external-build.log', 'prerequisite-build.log', 'renderer-configuration.json'}


class Services(unittest.TestCase):
    def test_service_file_has_the_freshness_check_and_one_service_per_database(self):
        text = rt.postgres_services(['mosip_audit', 'mosip_kernel']).decode()
        for section in ('[kit_freshness]', '[kit_mosip_audit]', '[kit_mosip_kernel]'):
            self.assertIn(section, text)
        self.assertIn('dbname=postgres', text)
        self.assertIn('host=' + rt.rsi.PLACEHOLDER_IP, text)
        self.assertIn('port=5433', text)
        self.assertEqual(text.count('['), 3)

    def test_the_handoff_placeholder_must_match_the_compiled_cluster_id(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / 'kit-configuration.json').write_text(json.dumps({'cluster_id': 'c-aaaaa'}))
            rt.check_cluster_placeholder(folder, b'{"cluster_id": "c-aaaaa"}')
            for handoff in (b'{"cluster_id": "c-m-fixture"}', b'{}'):
                with self.assertRaisesRegex(ValueError, 'compile with --cluster-id'):
                    rt.check_cluster_placeholder(folder, handoff)
            (Path(folder) / 'kit-configuration.json').write_text(json.dumps({'cluster_id': None}))
            with self.assertRaises(ValueError):
                rt.check_cluster_placeholder(folder, b'{"cluster_id": "c-aaaaa"}')

    def test_the_masterdata_contract_is_repointed_at_the_bound_schema_packet_with_a_valid_self_hash(self):
        from reference_masterdata import canonical
        contract = {'schema_version': 1, 'version': 'old', 'source': {'schema_packet_sha256': 'f' * 64, 'consumer_digest': 'keep'}, 'tables': {'a': 1}}
        schema = json.dumps({'lock_sha256': 'x', 'contracts': {'mosip_master': {}}}).encode()
        made = json.loads(rt.rebind_masterdata_contract(json.dumps(contract).encode(), schema))
        self.assertEqual(made['source']['schema_packet_sha256'], rt.digest(schema))
        self.assertEqual((made['source']['consumer_digest'], made['tables']), ('keep', {'a': 1}))
        self.assertEqual(made['version'], rt.hashlib.sha256(canonical({k: v for k, v in made.items() if k != 'version'})).hexdigest())
        with self.assertRaisesRegex(ValueError, 'lacks the fields'):
            rt.rebind_masterdata_contract(json.dumps({'source': {}}).encode(), schema)
        with self.assertRaisesRegex(ValueError, 'lacks the fields'):
            rt.rebind_masterdata_contract(json.dumps(contract).encode(), json.dumps({'contracts': {}}).encode())

    def test_each_cluster_has_its_own_placeholder_address(self):
        # Equal placeholders would let cluster-handoff map both clusters to the first host's address.
        self.assertNotEqual(rt.rsi.placeholder('main'), rt.rsi.placeholder('observ'))
        self.assertEqual(rt.rsi.placeholder('main'), rt.rsi.PLACEHOLDER_IP)

    def test_the_http_record_is_the_repository_record_and_names_five_wheels(self):
        record = (KIT / 'terraform/upstream/rancher-http-artifacts.json').read_bytes()
        self.assertEqual(rt.digest(record), 'd2a03ba064afb4fa2446a1e885402b0ca5ceb5645d23a592674f55727ce4ecf5')
        self.assertEqual(len(json.loads(record)['wheels']), 5)


@unittest.skipUnless(RETAINED.is_file() and CACHE.is_dir() and (CREDENTIALS / 'external.json').is_file()
                     and (KIT / 'private/locked-source-git').is_dir(), 'retained review, cache, credentials and Git cache required')
class AgainstTheRetainedReview(unittest.TestCase):
    def test_bound_files_and_bootstrap_sections_match_the_retained_platform_review(self):
        import registered_config
        enabled = registered_config.patched(**{REFERENCE.replace('-', '_'): {'mosip_captcha': True}})      # the retained review and its credentials were made with CAPTCHA on
        enabled.start()
        self.addCleanup(enabled.stop)
        retained = json.loads(RETAINED.read_text())['stages']['platform']
        lock = json.loads((KIT / 'upstream-lock.json').read_text())
        record = json.loads((KIT / 'terraform/upstream/observation-artifacts.json').read_text())
        with tempfile.TemporaryDirectory() as folder:
            external, _ = rc.merged(json.loads((CREDENTIALS / 'external.json').read_text()), 'p' * 40)
            path = Path(folder) / 'external.json'
            path.write_text(json.dumps(external)); path.chmod(0o600)
            compiled = Path(folder) / 'compiled'
            cri.compile_inputs(REFERENCE, compiled, CACHE, KIT / 'upstream-lock.json', 'c-aaaaa', True,
                               observation_credentials=CREDENTIALS / 'observation.json', external_credentials=path, git_cache=KIT / 'private/locked-source-git')
            review, files = rt.platform_review(REFERENCE, km.contract_configuration(REFERENCE), compiled, lock, record, CACHE,
                                               b'{"cluster_id": "c-aaaaa"}', path.read_bytes(),
                                               retained['bootstrap']['kubernetes']['kubectl']['sha256'], b'digest',
                                               (KIT / 'terraform/upstream/rancher-http-artifacts.json').read_bytes(), 'abc',
                                               datetime.datetime.now(datetime.timezone.utc))
        made = review['stages']['platform']
        bundle = lambda stage: {r['path'][len(rt.BUNDLE):] for r in stage['bound_files'] if r['path'].startswith(rt.BUNDLE)}
        self.assertEqual(bundle(made), bundle(retained) - ORPHANS)
        self.assertTrue(all(r['private'] for r in made['bound_files']))
        strip = lambda o: {k: strip(v) for k, v in o.items() if k != 'sha256'} if isinstance(o, dict) else o
        self.assertEqual(set(made['bootstrap']), set(retained['bootstrap']))
        for key in made['bootstrap']:
            if key != 'kubernetes':
                self.assertEqual(strip(made['bootstrap'][key]), strip(retained['bootstrap'][key]), key)
        self.assertEqual(strip(made['bootstrap']['kubernetes']['kubeconfigs']), strip(retained['bootstrap']['kubernetes']['kubeconfigs']))
        self.assertEqual((made['approved'], made['capacity_apply_allowed']), (False, False))
        self.assertEqual(made['tfvars_path'], retained['tfvars_path'])
        import review_preparation as rp
        rebound = rp.stage_rebind(json.loads(json.dumps(review)))['stages']['platform']
        self.assertEqual((rebound['approved'], rebound['capacity_apply_allowed']), (False, False))
        self.assertTrue(any(r['path'].startswith(rt.SOURCE + 'terraform/layers/platform/') for r in rebound['bound_files']))



WORKLOAD_CONTRACT = json.dumps({'schema_version': 1, 'version': 'fixture', 'cluster': 'main', 'cluster_uid': 'REPLACE-WITH-LIVE-CLUSTER-UID',
                                'resources': [{'kind': 'Deployment', 'namespace': 'x', 'name': 'y', 'replicas': 1, 'images': ['r/i@sha256:' + '0' * 64]}]}).encode()
OBSERVATION_WORKLOAD_CONTRACT = json.dumps({'schema_version': 1, 'version': 'obs-fixture', 'cluster': 'observ', 'cluster_uid': 'REPLACE-WITH-LIVE-CLUSTER-UID',
                                            'resources': [{'kind': 'Deployment', 'namespace': 'cattle-system', 'name': 'rancher', 'replicas': 1, 'images': ['r/i@sha256:' + '1' * 64]}]}).encode()
RETAINED_MOSIP = KIT / 'private/2026-10-24-convergence/mosip-plan/stage.json'
MOSIP_ORPHANS = {'masterdata-window.json', 'mosip-build.log', 'renderer-configuration.json', 'resident-backend-review.json',
                 'resident-oidc-input-review.json', 'http/record.json'}


@unittest.skipUnless(RETAINED_MOSIP.is_file() and CACHE.is_dir() and (CREDENTIALS / 'mosip.json').is_file()
                     and (KIT / 'private/locked-source-git').is_dir(), 'retained review, cache, credentials and Git cache required')
class MosipAgainstTheRetainedReview(unittest.TestCase):
    def test_bound_files_and_bootstrap_sections_match_the_retained_mosip_review(self):
        retained = json.loads(RETAINED_MOSIP.read_text())['stages']['mosip']
        lock = json.loads((KIT / 'upstream-lock.json').read_text())
        contract = (RETAINED_MOSIP.parent / 'masterdata-contract.json').read_bytes()
        with tempfile.TemporaryDirectory() as folder:
            credentials = Path(folder) / 'mosip.json'
            credentials.write_bytes((CREDENTIALS / 'mosip.json').read_bytes()); credentials.chmod(0o600)
            compiled = Path(folder) / 'compiled'
            cri.compile_inputs(REFERENCE, compiled, CACHE, KIT / 'upstream-lock.json', 'c-aaaaa', True,
                               mosip_credentials=credentials, git_cache=KIT / 'private/locked-source-git')
            review, files = rt.mosip_review(REFERENCE, km.contract_configuration(REFERENCE), compiled, lock, CACHE, b'{"cluster_id": "c-aaaaa"}', contract,
                                            retained['bootstrap']['kubernetes']['kubectl']['sha256'], b'digest', 'abc',
                                            datetime.datetime.now(datetime.timezone.utc), workload_contract=WORKLOAD_CONTRACT,
                                            observation_workload_contract=OBSERVATION_WORKLOAD_CONTRACT)
        made = review['stages']['mosip']
        bundle = lambda stage: {r['path'][len(rt.BUNDLE):] for r in stage['bound_files'] if r['path'].startswith(rt.BUNDLE)}
        expected = {p for p in bundle(retained) - MOSIP_ORPHANS if not p.startswith('http/')} | {
            'workload-contract.json', 'observation-workload-contract.json'}
        self.assertEqual(bundle(made), expected)
        strip = lambda o: {k: strip(v) for k, v in o.items() if k != 'sha256'} if isinstance(o, dict) else o
        self.assertEqual(set(made['bootstrap']) - {'workload_contract', 'observation_workload_contract'}, set(retained['bootstrap']))
        self.assertEqual(json.loads(files['observation-workload-contract.json']), json.loads(OBSERVATION_WORKLOAD_CONTRACT))
        self.assertIn('workload_contract', made['bootstrap'])
        self.assertIn('observation_workload_contract', made['bootstrap'])
        for key in ('lock', 'rancher_handoff', 'postgres'):
            self.assertEqual(strip(made['bootstrap'][key]), strip(retained['bootstrap'][key]), key)
        self.assertEqual(made['bootstrap']['masterdata']['window'], {})  # cluster-handoff writes it from the platform initialization run
        for key in ('contract', 'schema'):
            self.assertEqual(strip(made['bootstrap']['masterdata'][key]), strip(retained['bootstrap']['masterdata'][key]), key)
        self.assertEqual(made['tfvars_path'], retained['tfvars_path'])
        import review_preparation as rp
        rebound = rp.stage_rebind(json.loads(json.dumps(review)))['stages']['mosip']
        self.assertEqual((rebound['approved'], rebound['capacity_apply_allowed']), (False, False))

    def test_mosip_review_requires_a_separate_observation_contract(self):
        with self.assertRaisesRegex(ValueError, 'Observation workload contract'):
            rt.mosip_review(REFERENCE, {}, '.', {}, '.', b'', b'', 'k' * 64, b'', 'abc', None,
                            workload_contract=WORKLOAD_CONTRACT)

    def test_observation_contract_is_rendered_from_compiled_inputs_and_locked_charts(self):
        from reference_chain_builders import Builders
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            compiled = root / 'compiled-observation'; inputs = compiled / 'observation'; inputs.mkdir(parents=True)
            cache = root / 'cache'; cache.mkdir()
            names = ('rancher', 'ingress-nginx', 'keycloak')
            digests = {name: (name[0] * 64) for name in names}
            namespaces = {'rancher': 'cattle-system', 'ingress-nginx': 'ingress-nginx', 'keycloak': 'keycloak'}
            for name in names:
                (inputs / (name + '.json')).write_text(json.dumps({'namespace': namespaces[name], 'values': {'name': name}, 'sets': {}}))
                (cache / (digests[name] + '.tgz')).write_bytes(b'locked-chart-' + name.encode())
            builder = Builders.__new__(Builders)
            builder.environment, builder.cache = REFERENCE, [cache]
            builder.lock = lambda: {'charts': [{'uses': [{'layer': 'external', 'release': 'keycloak'}],
                                               'sha256': digests['keycloak']}]}
            builder.observation_record = lambda: {'charts': [{'name': name, 'sha256': digests[name]}
                                                              for name in ('rancher', 'ingress-nginx')]}
            builder.lock_sha = lambda: 'f' * 64
            with patch('reference_chain_builders.wc.helm_binary', return_value=Path('locked-helm')) as helm, \
                 patch('reference_chain_builders.wc.contract', return_value={'cluster': 'observ'}) as contract:
                raw = builder.observation_workload_contract(compiled)
            self.assertEqual(json.loads(raw), {'cluster': 'observ'})
            self.assertEqual(contract.call_args.kwargs['cluster'], 'observ')
            releases = contract.call_args.args[1]
            self.assertEqual({row['name'] for row in releases}, set(names))
            self.assertEqual({row['namespace'] for row in releases}, set(namespaces.values()))
            self.assertEqual(helm.call_count, 1)



RETAINED_OBSERVATION = KIT / 'private/2026-10-23-integrated-apps/observation-plan/stage.json'


@unittest.skipUnless(RETAINED_OBSERVATION.is_file() and CACHE.is_dir() and (CREDENTIALS / 'observation.json').is_file(), 'retained review, cache and credentials required')
class ObservationAgainstTheRetainedReview(unittest.TestCase):
    def build(self, folder):
        lock = json.loads((KIT / 'upstream-lock.json').read_text())
        record = json.loads((KIT / 'terraform/upstream/observation-artifacts.json').read_text())
        compiled = Path(folder) / 'compiled'
        cri.compile_inputs(REFERENCE, compiled, CACHE, KIT / 'upstream-lock.json', 'c-m-fixture', True, observation_credentials=CREDENTIALS / 'observation.json')
        return rt.observation_review(REFERENCE, km.contract_configuration(REFERENCE), compiled, lock, record, CACHE,
                                     (CREDENTIALS / 'observation.json').read_bytes(), 'k' * 64, b'digest',
                                     (KIT / 'terraform/upstream/rancher-http-artifacts.json').read_bytes(),
                                     rt.digest((KIT / 'upstream-lock.json').read_bytes()), 'abc', datetime.datetime.now(datetime.timezone.utc))

    def test_bound_files_and_layer_variables_match_the_retained_observation_review(self):
        retained = json.loads(RETAINED_OBSERVATION.read_text())['stages']['observation']
        with tempfile.TemporaryDirectory() as folder:
            review, files = self.build(folder)
        made = review['stages']['observation']
        bundle = lambda stage: {r['path'][len(rt.BUNDLE):] for r in stage['bound_files'] if r['path'].startswith(rt.BUNDLE)}
        self.assertEqual(bundle(made), bundle(retained))
        deployed = json.loads((RETAINED_OBSERVATION.parent.parent / 'observation-deploy/stage.json').read_text())['stages']['observation']['bootstrap']
        self.assertEqual(set(made['bootstrap']), set(deployed))  # the section the deploy path needs, as in the deployed review
        strip = lambda o: {k: strip(v) for k, v in o.items() if k != 'sha256'} if isinstance(o, dict) else o
        for key in ('lock', 'http', 'observation_credentials'):
            self.assertEqual(strip(made['bootstrap'][key]), strip(deployed[key]), key)
        self.assertEqual(strip(made['bootstrap']['kubernetes']['kubeconfigs']), strip(deployed['kubernetes']['kubeconfigs']))
        self.assertTrue(all(r['private'] for r in made['bound_files']))
        old = json.loads((RETAINED_OBSERVATION.parent / 'observation.tfvars.json').read_text())['reference']
        new = json.loads(files['observation.tfvars.json'])['reference']
        strip = lambda o: {k: strip(v) for k, v in o.items() if k != 'sha256'} if isinstance(o, dict) else o
        for key in old:
            if key != 'storage':
                self.assertEqual(strip(new[key]), strip(old[key]), key)
        self.assertEqual(new['stage'], 'observation')
        self.assertEqual(new['prerequisites'], {'chart_paths': {}, 'inputs': {}})

    def test_cluster_handoff_binds_the_deploy_form_and_reads_both_cluster_identities(self):
        import review_preparation as rp
        with tempfile.TemporaryDirectory() as folder:
            review, files = self.build(folder)
            root = Path(folder)
            bundle, runs, kit = root / 'bundle', root / 'runs', root / 'kit'
            for relative, source in files.items():
                target = bundle / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(source.read_bytes() if isinstance(source, Path) else source)
            (bundle / 'tools').mkdir(exist_ok=True)
            (bundle / 'tools/kubectl').write_bytes(b'kubectl')
            review['stages']['observation']['bootstrap']['kubernetes']['kubectl']['sha256'] = rt.digest(b'kubectl')
            (runs / 'h/hosts').mkdir(parents=True); (runs / 'c').mkdir(parents=True)
            (runs / 'h/hosts/main.kubeconfig').write_text('server: https://10.0.3.164:6443\n')
            (runs / 'h/hosts/observ.kubeconfig').write_text('server: https://10.0.3.206:6443\n')
            (runs / 'h/hosts/postgres.password').write_text('NewSecretValue98765\n')
            (runs / 'c/foundation-inventory.json').write_text('{}')
            fetch_for = lambda run: (lambda name, target: Path(target).write_bytes(((runs / ('h' if run == '11' else 'c')) / name).read_bytes()))
            for name in ('scripts/operations/a.py', 'upstream-lock.json', 'terraform/esignet-lock.json', 'sandbox-kit.config.json',
                         'scripts/implementation/kit_environments.py', '.github/workflows/sandbox-kit-reference-stages.yml'):
                (kit / name).parent.mkdir(parents=True, exist_ok=True); (kit / name).write_bytes(b'x')
            stage = rp.cluster_handoff(review, bundle, '11x22', fetch_for, lambda tool, config: 'uid-' + config.name.split('.')[0], kit=kit)['stages']['observation']
            self.assertEqual(stage['bootstrap']['kubernetes']['cluster_uids'], {'main': 'uid-main', 'observ': 'uid-observ'})
            tfvars = json.loads((bundle / 'observation.tfvars.json').read_text())['reference']
            self.assertEqual((tfvars['storage']['main_server'], tfvars['storage']['observation_server']), ('10.0.3.164', '10.0.3.206'))

    def test_cluster_handoff_binds_a_stage_without_bootstrap_to_the_live_addresses(self):
        import review_preparation as rp
        with tempfile.TemporaryDirectory() as folder:
            review, files = self.build(folder)
            root = Path(folder)
            bundle, runs = root / 'bundle', root / 'runs'
            for relative, source in files.items():
                target = bundle / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(source.read_bytes() if isinstance(source, Path) else source)
            (bundle / 'tools').mkdir(exist_ok=True)
            (bundle / 'tools/kubectl').write_bytes(b'kubectl')  # the real bundle copies the tool from the retained review in S3
            (runs / 'h' / 'hosts').mkdir(parents=True); (runs / 'c').mkdir(parents=True)
            (runs / 'h/hosts/main.kubeconfig').write_text('server: https://10.0.3.164:6443\n')
            (runs / 'h/hosts/observ.kubeconfig').write_text('server: https://10.0.3.206:6443\n')
            (runs / 'h/hosts/postgres.password').write_text('NewSecretValue98765\n')
            (runs / 'c/foundation-inventory.json').write_text('{}')
            fetch_for = lambda run: (lambda name, target: Path(target).write_bytes(((runs / ('h' if run == '11' else 'c')) / name).read_bytes()))
            kit = root / 'kit'
            for name in ('scripts/operations/a.py', 'upstream-lock.json', 'terraform/esignet-lock.json', 'sandbox-kit.config.json',
                         'scripts/implementation/kit_environments.py', '.github/workflows/sandbox-kit-reference-stages.yml'):
                (kit / name).parent.mkdir(parents=True, exist_ok=True); (kit / name).write_bytes(b'x')
            review['stages']['observation'].pop('bootstrap')  # the plan form of the stage has none; the handoff must still bind it
            stage = rp.cluster_handoff(review, bundle, '11x22', fetch_for, lambda tool, config: 'unused', kit=kit)['stages']['observation']
            tfvars = json.loads((bundle / 'observation.tfvars.json').read_text())['reference']
            self.assertEqual((tfvars['storage']['main_server'], tfvars['storage']['observation_server']), ('10.0.3.164', '10.0.3.206'))
            self.assertIn('10.0.3.164', (bundle / 'main.kubeconfig').read_text())
            self.assertEqual(stage['tfvars_sha256'], rp.digest((bundle / 'observation.tfvars.json').read_bytes()))
            self.assertNotIn('bootstrap', stage)



RETAINED_RANCHER = KIT / 'private/2026-10-23-integrated-apps/rancher-deploy/stage.json'
PRODUCTION = KIT / 'private/production-inputs'


@unittest.skipUnless(RETAINED_RANCHER.is_file() and CACHE.is_dir() and (PRODUCTION / 'rancher/saml-signing.key').is_file(), 'retained review, cache and production inputs required')
class RancherAgainstTheRetainedReview(unittest.TestCase):
    def build(self):
        retained = json.loads(RETAINED_RANCHER.read_text())['stages']['rancher']
        read = lambda name: (PRODUCTION / name).read_bytes()
        review, files = rt.rancher_review(REFERENCE, CACHE, read('credentials/main.json'), read('credentials/rancher-runtime.json'),
                                          read('rancher/saml-signing.key'), read('rancher/saml-signing.crt'),
                                          retained['bootstrap']['kubernetes']['kubectl']['sha256'], b'digest',
                                          (KIT / 'terraform/upstream/rancher-http-artifacts.json').read_bytes(),
                                          rt.digest((KIT / 'upstream-lock.json').read_bytes()), 'abc', datetime.datetime.now(datetime.timezone.utc))
        return retained, review, files

    def test_bound_files_and_bootstrap_sections_match_the_retained_rancher_review(self):
        retained, review, files = self.build()
        made = review['stages']['rancher']
        bundle = lambda stage: {r['path'][len(rt.BUNDLE):]: r['sha256'] for r in stage['bound_files'] if r['path'].startswith(rt.BUNDLE)}
        mine, theirs = bundle(made), bundle(retained)
        self.assertEqual(set(mine), set(theirs))
        for name in ('admin-identity.json', 'rancher-runtime.json', 'saml-signing.key', 'saml-signing.crt'):
            self.assertEqual(mine[name], theirs[name], name)  # byte copies of the retained production inputs
        strip = lambda o: {k: strip(v) for k, v in o.items() if k != 'sha256'} if isinstance(o, dict) else o
        self.assertEqual(set(made['bootstrap']), set(retained['bootstrap']))
        for key in made['bootstrap']:
            if key != 'kubernetes':
                self.assertEqual(strip(made['bootstrap'][key]), strip(retained['bootstrap'][key]), key)
        self.assertEqual((made['approved'], made['capacity_apply_allowed']), (False, False))
        self.assertNotIn('authorization_id', made)

    def test_write_review_makes_a_private_tree_and_never_overwrites(self):
        _, review, files = self.build()
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / 'review'
            sha = rt.write_review(review, files, output)
            self.assertEqual(sha, rt.digest((output / 'stage.json').read_bytes()))
            self.assertEqual(oct(output.stat().st_mode & 0o777), '0o700')
            for path in output.rglob('*'):
                if path.is_file():
                    self.assertEqual(oct(path.stat().st_mode & 0o777), '0o600', str(path))
            for row in review['stages']['rancher']['bound_files']:
                relative = row['path'][len(rt.BUNDLE):]
                if relative != 'tools/kubectl':  # the tool is copied in S3 from a retained review
                    self.assertEqual(rt.digest((output / relative).read_bytes()), row['sha256'], relative)
            with self.assertRaises(FileExistsError):
                rt.write_review(review, files, output)

    def test_cluster_handoff_binds_the_rancher_review_to_live_clusters(self):
        import review_preparation as rp
        _, review, files = self.build()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            bundle, runs, kit = root / 'bundle', root / 'runs', root / 'kit'
            for relative, source in files.items():
                target = bundle / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(source.read_bytes() if isinstance(source, Path) else source)
            (bundle / 'tools').mkdir(exist_ok=True)
            tool = b'kubectl'
            (bundle / 'tools/kubectl').write_bytes(tool)
            review['stages']['rancher']['bootstrap']['kubernetes']['kubectl']['sha256'] = rt.digest(tool)
            (runs / 'h/hosts').mkdir(parents=True); (runs / 'c').mkdir(parents=True)
            (runs / 'h/hosts/main.kubeconfig').write_text('server: https://10.0.3.164:6443\n')
            (runs / 'h/hosts/observ.kubeconfig').write_text('server: https://10.0.3.206:6443\n')
            (runs / 'h/hosts/postgres.password').write_text('NewSecretValue98765\n')
            (runs / 'c/foundation-inventory.json').write_text('{}')
            fetch_for = lambda run: (lambda name, target: Path(target).write_bytes(((runs / ('h' if run == '11' else 'c')) / name).read_bytes()))
            for name in ('scripts/operations/a.py', 'upstream-lock.json', 'terraform/esignet-lock.json', 'sandbox-kit.config.json',
                         'scripts/implementation/kit_environments.py', '.github/workflows/sandbox-kit-reference-stages.yml'):
                (kit / name).parent.mkdir(parents=True, exist_ok=True); (kit / name).write_bytes(b'x')
            stage = rp.cluster_handoff(review, bundle, '11x22', fetch_for, lambda tool, config: 'uid-' + config.name.split('.')[0], kit=kit)['stages']['rancher']
            self.assertEqual(stage['bootstrap']['kubernetes']['cluster_uids'], {'main': 'uid-main', 'observ': 'uid-observ'})
            self.assertIn('10.0.3.206', (bundle / 'observ.kubeconfig').read_text())
            self.assertFalse(stage['approved'])



def fixture_lock(directory):
    """A lock naming three artifacts (one OS package, one tarball, one tree file), each present in `directory` by content."""
    contents = {'os/a.deb': b'package', 'csi.tgz': b'chart', 'rke2/install.sh': b'#!/bin/sh\n'}
    hashes = {name: rt.digest(raw) for name, raw in contents.items()}
    directory = Path(directory)
    (directory / (hashes['os/a.deb'] + '.deb')).write_bytes(contents['os/a.deb'])
    (directory / (hashes['csi.tgz'] + '.tgz')).write_bytes(contents['csi.tgz'])
    (directory / 'rke2').mkdir()
    (directory / 'rke2/install.sh').write_bytes(contents['rke2/install.sh'])
    return {'foundation_test': {'artifact_hashes': hashes}}


TLS = {'tls/main.crt': b'CERT-main', 'tls/main.key': b'-----BEGIN PRIVATE KEY-----\nm\n', 'tls/observ.crt': b'CERT-obs', 'tls/observ.key': b'-----BEGIN PRIVATE KEY-----\no\n'}
SSH = b'-----BEGIN OPENSSH PRIVATE KEY-----\nk\n-----END OPENSSH PRIVATE KEY-----\n'
DOMAIN = 'sandboxkit.sandbox.fixture.invalid'


class HostsReview(unittest.TestCase):
    NOW = datetime.datetime(2026, 11, 15, tzinfo=datetime.timezone.utc)

    def build(self, folder, **changes):
        lock = fixture_lock(folder)
        arguments = dict(environment=REFERENCE, ssh_key=SSH, tls=TLS, vpc_id='vpc-0123456789abcdef0', public_hosts=['api.' + DOMAIN],
                         domain=DOMAIN, lock=lock, search_directories=[folder], revision='abc', now=self.NOW)
        arguments.update(changes)
        return rt.hosts_review(**arguments)

    def test_artifacts_are_exactly_the_locked_ones_resolved_by_hash_and_marked_public(self):
        with tempfile.TemporaryDirectory() as folder:
            review, files = self.build(folder)
        stage = review['stages']['hosts']
        rows = {r['path'][len(rt.BUNDLE):]: r for r in stage['bound_files']}
        self.assertEqual({n for n in rows if n.startswith('artifacts/')}, {'artifacts/os/a.deb', 'artifacts/csi.tgz', 'artifacts/rke2/install.sh'})
        self.assertTrue(all(not rows[n]['private'] for n in rows if n.startswith('artifacts/')))
        self.assertTrue(all(rows[n]['private'] for n in ('ssh-key', 'host-review.json', 'inventory.json', 'materials/tls/main.key')))
        self.assertEqual((stage['approved'], stage['capacity_apply_allowed']), (False, False))
        host_review = json.loads(files['host-review.json'])
        self.assertEqual((host_review['scope'], host_review['phase'], host_review['approved']), (rt.ke.reference_identity()['id'] + '-reference-host-bootstrap', 'deploy', False))
        self.assertEqual(set(host_review['material_hashes']), set(rt.HOST_TLS))
        self.assertEqual(host_review['main_public_hosts'], ['api.' + DOMAIN])

    def test_a_file_that_does_not_match_the_lock_is_never_accepted(self):
        with tempfile.TemporaryDirectory() as folder:
            lock = fixture_lock(folder)
            (Path(folder) / 'rke2/install.sh').write_bytes(b'tampered')
            with self.assertRaisesRegex(ValueError, 'No verified file'):
                rt.hosts_review(REFERENCE, SSH, TLS, 'vpc-0123456789abcdef0', ['api.' + DOMAIN], DOMAIN, lock, [folder], 'abc', self.NOW)

    def test_refuses_wrong_inputs(self):
        for label, change in {'missing certificate': dict(tls={k: v for k, v in TLS.items() if k != 'tls/observ.crt'}),
                              'swapped key and certificate': dict(tls=dict(TLS, **{'tls/main.crt': TLS['tls/main.key']})),
                              'public ssh key': dict(ssh_key=b'ssh-ed25519 AAAA'), 'bad vpc': dict(vpc_id='vpc-1'),
                              'foreign host': dict(public_hosts=['api.other.example.org']), 'no hosts': dict(public_hosts=[])}.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as folder, self.assertRaises(ValueError):
                self.build(folder, **change)

    def test_goes_through_the_real_hosts_prepare_for_the_reference_inventory(self):
        import review_preparation as rp
        sys.path.insert(0, str(KIT / 'tests'))  # that fixture module imports its sibling by name
        from test_reference_transport import with_disks
        inventory = with_disks
        with tempfile.TemporaryDirectory() as folder:
            review, files = self.build(folder)
            bundle = Path(folder) / 'bundle'
            for relative, source in files.items():
                target = bundle / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(source.read_bytes() if isinstance(source, Path) else source)
            fetch = lambda name, target: Path(target).write_text(json.dumps(inventory()))
            prepared = rp.hosts_prepare(review, bundle, fetch, self.NOW)
            host_review = json.loads((bundle / 'host-review.json').read_bytes())
            self.assertEqual(host_review['scope'], rt.ke.reference_identity()['id'] + '-reference-host-bootstrap')
            self.assertEqual(len(host_review['initialize_volume_ids']), 4)
            self.assertEqual(prepared['stages']['hosts']['host_bootstrap']['review']['sha256'], rp.digest((bundle / 'host-review.json').read_bytes()))
            self.assertTrue(any(r['path'].startswith(rp.SOURCE + 'scripts/operations/reference_transport.py') for r in prepared['stages']['hosts']['bound_files']))


RETAINED_HOSTS = KIT / 'private/2026-10-22-live-deployment/host-bundle/stage.json'


@unittest.skipUnless(RETAINED_HOSTS.is_file() and CACHE.is_dir() and (PRODUCTION / 'tls/observ.crt').is_file()
                     and (KIT / 'private/os-lock-2026-11-14/cache').is_dir(), 'retained review, caches and production inputs required')
class HostsAgainstTheRetainedReview(unittest.TestCase):
    def test_generated_hosts_review_matches_the_retained_structure(self):
        retained = json.loads(RETAINED_HOSTS.read_text())['stages']['hosts']
        old_review = json.loads((RETAINED_HOSTS.parent / 'host-review.json').read_text())
        lock = json.loads((KIT / 'upstream-lock.json').read_text())
        tls = {name: (PRODUCTION / name).read_bytes() for name in rt.HOST_TLS}
        directories = [CACHE, KIT / 'private/os-lock-2026-11-14/cache', KIT / 'private/2.6-storage-runner/artifacts']
        review, files = rt.hosts_review('sandboxkit', (PRODUCTION / 'ssh/id_ed25519').read_bytes(), tls, old_review['vpc_id'],
                                        old_review['main_public_hosts'], 'sandboxkit.sandbox.fixture.invalid', lock, directories, 'abc',
                                        datetime.datetime.now(datetime.timezone.utc))
        made = review['stages']['hosts']
        names = lambda stage: {r['path'][len(rt.BUNDLE):] for r in stage['bound_files'] if r['path'].startswith(rt.BUNDLE)}
        self.assertEqual(len(names(made)), len(names(retained)))
        self.assertEqual({n for n in names(made) if '/os/' not in n}, {n for n in names(retained) if '/os/' not in n})
        strip = lambda o: {k: strip(v) for k, v in o.items() if k != 'sha256'} if isinstance(o, dict) else o
        self.assertEqual(strip(made['host_bootstrap']), strip(retained['host_bootstrap']))
        self.assertEqual(set(json.loads(files['host-review.json'])), set(old_review))
        # the six non-OS artifacts are byte-identical to the ones the retained review bound
        rows = lambda stage: {r['path']: r['sha256'] for r in stage['bound_files']}
        for name, sha in rows(made).items():
            if name.startswith(rt.BUNDLE + 'artifacts/') and '/os/' not in name:
                self.assertEqual(sha, rows(retained)[name], name)


if __name__ == '__main__':
    unittest.main()
