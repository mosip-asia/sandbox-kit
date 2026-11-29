"""Tests for the runner-side reference stage reviews (observation, Rancher, platform, MOSIP)."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import kit_environments as ke
import reference_chain_builders as rcb
import reference_review_runner as runner
from test_chain_gate import Chain, Owner, Store

NOW = dt.datetime(2026, 11, 22, 12, 0, tzinfo=dt.timezone.utc)
SHA = 'a' * 40
SSH = b'-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n'
TLS = {'tls/main.crt': b'-----BEGIN CERTIFICATE-----\nM\n', 'tls/main.key': b'-----BEGIN PRIVATE KEY-----\nM\n',
       'tls/observ.crt': b'-----BEGIN CERTIFICATE-----\nO\n', 'tls/observ.key': b'-----BEGIN PRIVATE KEY-----\nO\n'}
SAML = {'certificate': '-----BEGIN CERTIFICATE-----\nS\n', 'private_key': '-----BEGIN PRIVATE KEY-----\nS\n'}
CAPTCHA = ('site-value-1', 'secret-value-1')
CONTRACT = b'{"version": "v"}\n'


def bundle():
    from build_external_bootstrap import CAPTCHA_KEYS
    return {'external_generated': {'dbuser_password': 'p' * 40, 'bootstrap': {'minio_root_user': 'kitabc', 'minio_root_password': 'm' * 40},
                                   'keycloak_client_secrets': {'c1': 's' * 40}},
            'mosip': {'conf_secrets': {'a': 'b'}, 'minio_root_user': 'kitabc', 'minio_root_password': 'm' * 40},
            'observation': {'rancher_bootstrap_password': 'r' * 40},
            'main_generated': {'keycloak_admin_password': 'k' * 40},
            'rancher_runtime': {'bootstrap_password': 'r' * 40, 'admin_password': 'a' * 40},
            'prerequisites': {'grafana_admin_password': 'g' * 40}}


class Secrets:
    constructed = []

    def __init__(self, *args, **kwargs):
        Secrets.constructed.append(args)

    def read(self, name):
        values = {'runner-inputs': json.dumps(bundle()).encode(), 'saml-signing': json.dumps(SAML).encode(),
                  'ssh-private-key': SSH}
        return values[name], 'v1'


IDENTITY = {'keycloak_admin_user': 'admin', 'admin_firstname': 'admin', 'admin_email': 'admin@example.org'}


class FakeBuilders:
    """Stands in for the real builders, which need the locked charts: it records what it was given and writes a review."""

    def __init__(self, test, inputs, work):
        self.test, self.inputs, self.work = test, Path(inputs), Path(work)
        test.seen_inputs = sorted(p.relative_to(self.inputs).as_posix() for p in self.inputs.rglob('*') if p.is_file())
        external = self.inputs / 'credentials/external.json'
        test.seen_external = external.read_bytes() if external.is_file() else None
        test.modes = {p.relative_to(self.inputs).as_posix(): stat.S_IMODE(p.stat().st_mode)
                      for p in self.inputs.rglob('*') if p.is_file()}
        test.built = []
        main = self.inputs / 'credentials/main.json'
        test.seen_main = main.read_bytes() if main.is_file() else None

    def _write(self, stage, directory):
        directory = Path(directory)
        directory.mkdir(mode=0o700, parents=True)
        (directory / 'stage.json').write_text(json.dumps({'environment': 'e', 'stages': {stage: {'bound_files': []}}}))
        self.test.built.append(stage)

    def build_observation(self, directory):
        self._write('observation', directory)

    def build_rancher(self, directory):
        self._write('rancher', directory)

    def build_platform(self, directory):
        self._write('platform', directory)

    def build_mosip(self, directory):
        self._write('mosip', directory)

    def place_kubectl(self, directory):
        self.test.events.append(('place_kubectl', Path(directory).name))
        if self.test.placement_error:
            raise ValueError(self.test.placement_error)
        return True


class ReferenceReviewTests(unittest.TestCase):
    def setUp(self):
        self.config = ke.load()
        self.env = ke.reference_identity()['id']
        registered = ke.environment(self.env, self.config)
        self.record = dispatch.build_authorization(
            environment=self.env, lifecycle_scope='rehearsal-and-teardown', actor='operator',
            repository=self.config['github']['repository'], ref='refs/heads/' + self.config['github']['branch'],
            commit=SHA, run_id='1', config_bytes=(KIT / 'sandbox-kit.config.json').read_bytes(),
            lock_digests=dispatch._lock_digests(KIT), profile=registered['profile'],
            capabilities=dispatch._capabilities(self.env, self.config), now=NOW)
        self.actions = {'repository': self.config['github']['repository'],
                        'ref': 'refs/heads/' + self.config['github']['branch'], 'sha': SHA,
                        'actor': 'operator', 'triggering_actor': 'operator'}
        self.retained, self.handoffs = [], []
        self.events, self.placement_error = [], None
        Chain.transitions = []

    @staticmethod
    def applied_before(stage):
        order = ('capacity', 'hosts', 'observation', 'rancher', 'platform', 'mosip')
        Chain.stages = {name: [['planned', 'authorized', 'applying', 'applied']] for name in order[:order.index(stage)]}

    def build(self, stage, attempts=None, **kwargs):
        self.applied_before(stage)
        def handoff(review, bundle, detail, fetch_for, cluster_uid, **options):
            self.events.append(('handoff', Path(bundle).name))
            self.handoffs.append((detail, sorted(options)))
            return review

        def retainer(environment, chain_id, stage_name, action, attempt, work, names, *, store):
            self.retained.append((stage_name, action, attempt, {n: (Path(work) / n).read_bytes() for n in names}))

        options = dict(
            actions=self.actions, now=NOW, config=self.config, store=Store(self.record), state_factory=Chain,
            ownership=Owner(), secret_factory=Secrets, captcha=CAPTCHA, tls_reader=lambda: TLS,
            cache_fn=lambda *a: None, git_fn=lambda destination: Path(destination),
            builders_factory=lambda environment, config, inputs, cache, work, revision, now, git: FakeBuilders(self, inputs, work),
            handoff_fn=handoff, retainer=retainer, bundle_validator=lambda value, lock, cache: value,
            lock={'charts': [], 'foundation_artifacts': []}, object_time=lambda run, name: NOW)
        options.update(kwargs)
        return runner.build(self.env, 'chain-1', stage,
                            attempts or {'hosts': 1, 'capacity': 1, 'rancher': 1, 'platform': 1}, 'c' * 64, **options)

    # -- the inputs tree
    def test_the_input_tree_has_exactly_the_files_the_reference_builders_require(self):
        files = runner.input_files(bundle(), SAML, CAPTCHA, SSH, TLS, CONTRACT, IDENTITY)
        with tempfile.TemporaryDirectory() as directory:
            root = runner.materialize(Path(directory) / 'in', files)
            for stage in ('observation', 'rancher', 'platform', 'mosip'):
                self.assertEqual(rcb.missing_inputs(stage, root), [], stage)

    def test_external_credentials_carry_the_six_captcha_fields_and_only_when_asked(self):
        from build_external_bootstrap import CAPTCHA_KEYS
        document = json.loads(runner.input_files(bundle(), SAML, CAPTCHA, SSH, TLS, CONTRACT, IDENTITY)['credentials/external.json'])
        captcha = document['bootstrap']['captcha']
        self.assertEqual(set(captcha), set(CAPTCHA_KEYS))
        self.assertEqual({v for k, v in captcha.items() if k.endswith('site-key')}, {CAPTCHA[0]})
        self.assertEqual({v for k, v in captcha.items() if not k.endswith('site-key')}, {CAPTCHA[1]})
        self.assertEqual(document['bootstrap']['s3_pretext_value'], '')
        self.assertNotIn('credentials/external.json', runner.input_files(bundle(), SAML, None, SSH, TLS, CONTRACT, IDENTITY))

    def test_the_tree_is_owner_only_and_never_overwrites(self):
        files = runner.input_files(bundle(), SAML, CAPTCHA, SSH, TLS, CONTRACT, IDENTITY)
        with tempfile.TemporaryDirectory() as directory:
            root = runner.materialize(Path(directory) / 'in', files)
            for path in root.rglob('*'):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700 if path.is_dir() else 0o600, path)
            with self.assertRaises(FileExistsError):
                runner.materialize(root, files)

    def test_the_captcha_pair_is_refused_by_name_and_never_invented(self):
        with self.assertRaises(ValueError) as caught:
            runner.captcha_from_environment({})
        self.assertIn('MOSIP_CAPTCHA_SITE_KEY', str(caught.exception))
        self.assertIn('MOSIP_CAPTCHA_SECRET_KEY', str(caught.exception))
        self.assertEqual(runner.captcha_from_environment({'MOSIP_CAPTCHA_SITE_KEY': 'a', 'MOSIP_CAPTCHA_SECRET_KEY': 'b'}), ('a', 'b'))

    # -- the stages
    def test_each_stage_is_gated_built_bound_with_its_documented_runs_and_retained_sealed(self):
        expected = {'observation': '1001x2001', 'rancher': '1001x2001', 'platform': '1001x2001x3001', 'mosip': '1001x2001x3001x4001'}
        for stage, detail in expected.items():
            self.retained, self.handoffs = [], []
            result = self.build(stage, masterdata_contract=CONTRACT if stage == 'mosip' else None)
            self.assertEqual(result['stage'], stage)
            self.assertEqual(self.handoffs[0][0], detail, stage)
            name, action, attempt, files = self.retained[0]
            self.assertEqual((name, action, set(files)), (stage, 'plan', {'bundle.tar', 'stage.json'}))
            self.assertEqual(result['review_sha256'], hashlib.sha256(files['stage.json']).hexdigest())
            self.assertEqual(result['bundle_sha256'], hashlib.sha256(files['bundle.tar']).hexdigest())

    def test_the_rancher_admin_identity_the_stage_binds_has_the_four_fields_with_the_environments_own_domain(self):
        self.build('rancher')
        identity = json.loads(self.seen_main)
        domain = ke.environment(self.env, self.config)['domain']
        self.assertEqual(set(identity), {'keycloak_admin_user', 'keycloak_admin_password', 'admin_email', 'admin_firstname'})
        self.assertEqual((identity['keycloak_admin_user'], identity['admin_email']), ('admin', 'admin@' + domain))
        self.assertEqual(identity['keycloak_admin_password'], 'k' * 40)               # the generated Observation Keycloak password, not a new one

    def test_secrets_are_read_for_the_gates_generation_and_the_authorized_commit_is_the_review_revision(self):
        Secrets.constructed = []
        seen = {}
        factory = lambda environment, config, inputs, cache, work, revision, now, git: (
            seen.update(revision=revision) or FakeBuilders(self, inputs, work))
        self.build('observation', builders_factory=factory)
        # (client, bucket, account, kms, environment, generation): the generation comes from the chain state, 'gen-1'.
        self.assertEqual([args[4:] for args in Secrets.constructed], [(self.env, 'gen-1')])
        self.assertEqual(seen['revision'], SHA)

    def test_a_run_at_another_commit_or_by_another_actor_is_refused_by_the_gate_before_any_secret_is_read(self):
        Secrets.constructed = []
        for edit in ({'sha': 'b' * 40}, {'actor': 'someone', 'triggering_actor': 'someone'}):
            with self.subTest(edit=edit), self.assertRaises(runner.ReferenceReviewFailure) as caught:
                self.build('observation', actions=dict(self.actions, **edit))
            self.assertEqual(str(caught.exception), 'gate')
        self.assertEqual(Secrets.constructed, [])

    def test_a_mosip_recovery_pass_binds_the_interrupted_record_and_only_mosip_has_one(self):
        calls = []

        def fetch(key, target):
            calls.append(key)
            Path(target).write_text(json.dumps({'status': 'started'}))

        def handoff(review, bundle, detail, fetch_for, cluster_uid, **options):
            # what the real recipe leaves behind: the live cluster identities the record's location derives from
            review['stages']['mosip'].update(bootstrap={'kubernetes': {'cluster_uids': {'main': 'u1', 'observ': 'u2'}}},
                                             bound_files=[])
            return review

        import review_preparation
        original = review_preparation.started_recover
        review_preparation.started_recover = lambda review, bundle, fetcher, name, record_time=None: (
            fetcher('environments/%s/initialization/gen/%s.json' % (review['environment'], name), Path(bundle) / 'previous.json')
            or review.update(recovered=True) or review)
        try:
            self.build('mosip', masterdata_contract=CONTRACT, recover=True, record_fetcher=fetch, handoff_fn=handoff, record_timer=lambda key: None)
        finally:
            review_preparation.started_recover = original
        self.assertEqual(calls, ['environments/e/initialization/gen/mosip.json'])
        self.assertTrue(json.loads(self.retained[0][3]['stage.json'])['recovered'])
        for stage in ('observation', 'rancher', 'platform'):
            with self.subTest(stage=stage), self.assertRaises(runner.ReferenceReviewFailure):
                self.build(stage, recover=True)

    def test_mosip_builds_the_platform_and_observation_inputs_its_workload_contract_needs_first(self):
        self.build('mosip', masterdata_contract=CONTRACT)
        self.assertEqual(self.built, ['platform', 'observation', 'mosip'])

    def test_only_platform_and_mosip_read_captcha_and_the_masterdata_window_is_only_asked_for_mosip(self):
        self.build('observation')
        self.assertNotIn('credentials/external.json', self.seen_inputs)
        self.build('platform')
        self.assertIn('credentials/external.json', self.seen_inputs)

    def test_stages_refuse_missing_attempts_a_missing_contract_and_a_selection_profile(self):
        with self.assertRaises(runner.ReferenceReviewFailure) as caught:
            self.build('platform', {'hosts': 1, 'capacity': 1})
        self.assertEqual(str(caught.exception), 'gate')
        with self.assertRaises(runner.ReferenceReviewFailure):
            self.build('mosip')
        self.assertEqual(self.retained, [])
        selection = next(e for e, v in self.config['environments'].items() if v['profile'] == 'hackathon')
        with self.assertRaises(runner.ReferenceReviewFailure):
            runner.build(selection, 'chain-1', 'observation', {'hosts': 1, 'capacity': 1}, 'c' * 64, actions=self.actions,
                         config=self.config)
        with self.assertRaises(runner.ReferenceReviewFailure):
            runner.build(self.env, 'chain-1', 'verify', {}, 'c' * 64, actions=self.actions, config=self.config)

    def with_mosip_captcha(self, enabled):
        import copy
        config = copy.deepcopy(self.config)
        config['environments'][self.env]['mosip_captcha'] = enabled
        return config

    def with_environment(self, values):
        previous = {k: os.environ.pop(k, None) for k in runner.CAPTCHA_ENV}
        os.environ.update(values)
        self.addCleanup(lambda: [os.environ.pop(k, None) for k in runner.CAPTCHA_ENV] and None)
        self.addCleanup(os.environ.update, {k: v for k, v in previous.items() if v is not None})

    def test_captcha_on_with_a_missing_pair_stops_the_platform_review_before_anything_is_built_or_retained(self):
        self.with_environment({})
        with self.assertRaises(runner.ReferenceReviewFailure) as caught:
            self.build('platform', captcha=None, config=self.with_mosip_captcha(True))
        self.assertEqual(str(caught.exception), 'inputs')
        self.assertIn('MOSIP_CAPTCHA', caught.exception.detail)
        self.assertEqual((self.retained, getattr(self, 'built', [])), ([], []))

    def test_captcha_on_carries_the_owners_pair_into_the_external_credentials(self):
        from build_external_bootstrap import CAPTCHA_KEYS
        self.with_environment({'MOSIP_CAPTCHA_SITE_KEY': 'owner-site', 'MOSIP_CAPTCHA_SECRET_KEY': 'owner-secret'})
        self.build('platform', captcha=None, config=self.with_mosip_captcha(True))
        captcha = json.loads(self.seen_external)['bootstrap']['captcha']
        self.assertEqual(set(captcha), set(CAPTCHA_KEYS))
        self.assertEqual({v for k, v in captcha.items() if k.endswith('site-key')}, {'owner-site'})
        self.assertEqual({v for k, v in captcha.items() if not k.endswith('site-key')}, {'owner-secret'})

    def test_captcha_off_needs_no_pair_and_carries_explicitly_empty_keys_even_if_a_real_one_is_in_the_environment(self):
        from build_external_bootstrap import CAPTCHA_KEYS
        self.assertIs(ke.environment(self.env, self.config)['mosip_captcha'], False)        # the shipped file states it off
        self.with_environment({})
        self.build('platform', captcha=None)                                                  # no secret, and nothing is refused
        captcha = json.loads(self.seen_external)['bootstrap']['captcha']
        self.assertEqual(captcha, dict.fromkeys(CAPTCHA_KEYS, ''))
        self.assertEqual(runner.captcha_from_environment({}, enabled=False), ('', ''))

    def test_captcha_off_never_carries_a_real_key_that_happens_to_be_in_the_environment(self):
        self.with_environment({'MOSIP_CAPTCHA_SITE_KEY': 'owner-site', 'MOSIP_CAPTCHA_SECRET_KEY': 'owner-secret'})
        self.build('platform', captcha=None)
        text = self.seen_external.decode()
        self.assertNotIn('owner-site', text)
        self.assertNotIn('owner-secret', text)
        self.assertEqual(runner.captcha_from_environment({'MOSIP_CAPTCHA_SITE_KEY': 'x', 'MOSIP_CAPTCHA_SECRET_KEY': 'y'}, enabled=False), ('', ''))

    def test_the_pinned_kubectl_is_placed_after_the_stage_is_built_and_before_its_handoff_for_every_stage(self):
        for stage in ('observation', 'rancher', 'platform', 'mosip'):
            self.events = []
            self.build(stage, masterdata_contract=CONTRACT if stage == 'mosip' else None)
            self.assertEqual(self.events[-2:], [('place_kubectl', stage), ('handoff', stage)], stage)

    def test_a_placement_failure_stops_before_the_handoff_names_its_phase_and_retains_nothing(self):
        self.placement_error = 'The pinned kubectl differs from the digest the review binds'
        with self.assertRaises(runner.ReferenceReviewFailure) as caught:
            self.build('observation')
        self.assertEqual(str(caught.exception), 'kubectl')
        self.assertNotIn(('handoff', 'observation'), self.events)
        self.assertEqual(self.retained, [])

    def test_a_handoff_failure_retains_nothing(self):
        def failing(*args, **kwargs):
            raise ValueError('cluster unreachable')
        with self.assertRaises(runner.ReferenceReviewFailure) as caught:
            self.build('platform', handoff_fn=failing)
        self.assertEqual(str(caught.exception), 'handoff')
        self.assertEqual(self.retained, [])

    def test_the_recipe_fetcher_resolves_each_run_to_its_retained_stage_and_refuses_unknown_runs(self):
        reads = []

        class Client:
            pass

        store = Store(self.record)
        original = runner.chain_stage_output.read
        runner.chain_stage_output.read = lambda env, chain, stage, action, attempt, name, *, store: (
            reads.append((stage, action, attempt, name)) or b'data')
        try:
            fetch_for = runner._fetcher(self.env, 'chain-1', store, {'hosts': 2, 'capacity': 3, 'rancher': 4, 'platform': 5})
            with tempfile.TemporaryDirectory() as directory:
                for run, name in ((1002, 'hosts/main.kubeconfig'), (2003, 'foundation-inventory.json'),
                                  (3004, 'rancher-handoff.json'), (4005, 'platform-first-initialization.json')):
                    fetch_for(run)(name, Path(directory) / 'x')
                with self.assertRaises(ValueError):
                    fetch_for(9999)
        finally:
            runner.chain_stage_output.read = original
        self.assertEqual(reads, [('hosts', 'deploy', 2, 'hosts/main.kubeconfig'), ('capacity', 'deploy', 3, 'foundation-inventory.json'),
                                 ('rancher', 'deploy', 4, 'rancher-handoff.json'),
                                 ('platform', 'deploy', 5, 'platform-first-initialization.json')])

    def test_the_masterdata_contract_must_match_its_cache_record(self):
        good = {'schema_version': 1, 'cache_key': 'a' * 64, 'contract_sha256': hashlib.sha256(CONTRACT).hexdigest()}

        class Client:
            def __init__(self, record, contract):
                self.files = {'binding.json': json.dumps(record).encode(), 'contract.json': contract}

            def get_object(self, **kw):
                import io
                return {'Body': io.BytesIO(self.files[kw['Key'].rsplit('/', 1)[1]])}

        def store(record, contract):
            return type('S', (), {'client': Client(record, contract), 'bucket': 'b', 'account_id': '1'})()
        digest = hashlib.sha256(CONTRACT).hexdigest()
        self.assertEqual(runner._read_masterdata_contract(self.env, 'a' * 64, digest, store=store(good, CONTRACT)), CONTRACT)
        with self.assertRaises(ValueError):
            runner._read_masterdata_contract(self.env, 'a' * 64, digest, store=store(good, b'tampered'))
        with self.assertRaises(ValueError):
            runner._read_masterdata_contract(self.env, 'b' * 64, digest, store=store(good, CONTRACT))
        with self.assertRaises(ValueError):
            runner._read_masterdata_contract(self.env, 'short', digest, store=store(good, CONTRACT))


if __name__ == '__main__':
    unittest.main()
