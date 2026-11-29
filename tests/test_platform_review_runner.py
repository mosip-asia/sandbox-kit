"""Tests for the runner-side platform review build."""
import datetime as dt
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import artifact_cache
import chain_authorization_dispatch as dispatch
import chain_stage_output
import kit_environments as ke
import platform_review_runner as runner
import selection_template as st
from test_chain_gate import Chain, Owner

NOW = dt.datetime(2026, 11, 17, 12, 0, tzinfo=dt.timezone.utc)
SHA = 'a' * 40
ISTIO = b'istio-chart'
PASSWORD = 'Abcdef0123456789xyz'
CSI = b'csi-chart'
LOCK = json.loads((KIT / 'upstream-lock.json').read_bytes())
CSI_SHA = LOCK['foundation_test']['artifact_hashes']['csi.tgz']


class Client:
    def __init__(self):
        self.objects = {}

    def put_object(self, **kw):
        if kw['Key'] in self.objects:
            raise RuntimeError('exists')
        self.objects[kw['Key']] = kw['Body']

    def get_object(self, **kw):
        return {'Body': io.BytesIO(self.objects[kw['Key']])}

    def head_object(self, **kw):
        body = self.objects[kw['Key']]
        return {'ContentLength': len(body), 'ServerSideEncryption': 'aws:kms',
                'SSEKMSKeyId': 'arn:aws:kms:ap-south-1:123456789012:key/k',
                'ETag': '"fixture"', 'VersionId': 'v1'}


class StoreWith:
    account_id, bucket = '123456789012', 'bucket'
    kms_key_arn = 'arn:aws:kms:ap-south-1:123456789012:key/k'
    storage_protection_verifier = staticmethod(lambda: True)

    def __init__(self, record):
        self.record, self.client = record, Client()

    def read(self, authorization_id):
        return self.record, 'v', 'd'


class PlatformReviewTests(unittest.TestCase):
    def setUp(self):
        Chain.transitions, Chain.stages = [], {'hosts': [['planned', 'authorized', 'applying', 'applied']]}
        self.config = ke.load()
        self.env = next(e for e, v in self.config['environments'].items() if v['profile'] == 'hackathon')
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
        self.store = StoreWith(self.record)
        out = Path(tempfile.mkdtemp())
        (out / 'hosts').mkdir()
        (out / 'hosts/main.kubeconfig').write_bytes(b'kubeconfig-secret')
        (out / 'hosts/postgres.password').write_bytes((PASSWORD + '\n').encode())
        chain_stage_output.retain(self.env, 'chain-1', 'hosts', 'deploy', 1, out,
                                  ['hosts/main.kubeconfig', 'hosts/postgres.password'], store=self.store)
        self.retained, self.compiled, self.handed = [], [], []
        self.kubectl = Path(tempfile.mkdtemp()) / 'kubectl'
        self.kubectl.write_bytes(b'kubectl-binary')

    def build(self, actions=None, owner=None, fail=None):
        def compile_fn(environment, size, cache, credentials, lock):
            self.compiled.append(credentials)
            return ({'global': {'a': 1}, 'mesh': {'b': 2}, 'rancher-monitoring-crd': {'c': 3}},
                    {'ext': {'d': 4}}, {'platform': {'istio-operator': ISTIO, 'rancher-monitoring-crd': b'crd'},
                                        'external': {'ext': b'extchart'}}, credentials['postgres_root_password'])

        def handoff(review, bundle, detail, fetch_for, uid):
            self.handed.append((detail, sorted(p.name for p in Path(bundle).iterdir())))
            target = Path(bundle) / '.probe'
            fetch_for(1001)('hosts/main.kubeconfig', target)
            self.handed.append(target.read_bytes())
            target.unlink()
            return review

        def retainer(environment, chain_id, stage, action, attempt, work, names, *, store):
            self.retained.append((stage, action, attempt, {n: (Path(work) / n).read_bytes() for n in names}))

        def tfvars(bucket, environment, sha):
            if fail == 'inputs':
                raise ValueError('boom')
            return json.dumps({'configuration': {'environment_id': environment}}).encode()

        creds = {'external_generated': {'dbuser_password': 'x' * 20, 'bootstrap': {'minio_root_user': 'kitabc'},
                                        'keycloak_client_secrets': {'c': 'y' * 20}}}
        lock = json.loads(json.dumps(LOCK))
        lock['foundation_test']['artifact_hashes']['csi.tgz'] = hashlib.sha256(CSI).hexdigest()
        self.store.client.objects[artifact_cache.object_key(self.env, hashlib.sha256(CSI).hexdigest())] = CSI
        with patch.object(st, 'ISTIO_OPERATOR_SHA', hashlib.sha256(ISTIO).hexdigest()), \
                patch.object(artifact_cache, 'materialize_charts', lambda *a, **k: 0):
            return runner.build(
                self.env, 'chain-1', 1, 1, 'c' * 64, actions=actions or self.actions, now=NOW, config=self.config,
                store=self.store, state_factory=Chain, ownership=owner or Owner(), tfvars_reader=tfvars,
                compile_fn=compile_fn, kubectl_fn=lambda: (self.kubectl, 'd' * 64, b''), handoff_fn=handoff,
                retainer=retainer, bundle_credentials=creds, lock=lock)

    def test_builds_binds_to_the_cluster_and_seals_the_bundle_leaving_the_attempt_for_the_plan_job(self):
        result = self.build()
        stage, action, attempt, files = self.retained[0]
        self.assertEqual((stage, action, attempt, sorted(files)), ('platform', 'plan', 1, ['bundle.tar', 'stage.json']))
        self.assertEqual(hashlib.sha256(files['stage.json']).hexdigest(), result['review_sha256'])
        self.assertEqual(hashlib.sha256(files['bundle.tar']).hexdigest(), result['bundle_sha256'])
        names = tarfile.open(fileobj=io.BytesIO(files['bundle.tar'])).getnames()
        for expected in ('stage.json', 'main.kubeconfig', 'tools/kubectl', 'charts/csi.tgz', 'main.tfvars.json'):
            self.assertIn(expected, names)
        self.assertEqual(Chain.transitions, [])   # the plan job records `planned`, after its Terraform plan exists
        self.assertEqual(result['attempt'], 1)

    def test_a_placeholder_password_feeds_the_compiler_and_the_handoff_reads_the_retained_kubeconfig(self):
        self.build()
        credentials = self.compiled[0]
        self.assertNotEqual(credentials['postgres_root_password'], PASSWORD)   # the real one only arrives via the handoff
        self.assertGreaterEqual(len(credentials['postgres_root_password']), 32)
        self.assertEqual(credentials['dbuser_password'], 'x' * 20)
        self.assertEqual(self.handed[0][0], '1001x2001')
        self.assertEqual(self.handed[1], b'kubeconfig-secret')

    def test_no_secret_value_appears_in_the_review_json(self):
        self.build()
        raw = self.retained[0][3]['stage.json']
        for secret in (PASSWORD.encode(), b'kubeconfig-secret', b'x' * 20):
            self.assertNotIn(secret, raw)

    def test_a_refused_gate_reads_and_retains_nothing(self):
        for kwargs in ({'actions': {**self.actions, 'actor': 'intruder'}}, {'owner': Owner(fail=True)}):
            with self.subTest(kwargs=list(kwargs)), self.assertRaises(runner.PlatformReviewFailure) as caught:
                self.build(**kwargs)
            self.assertEqual(str(caught.exception), 'gate')
        self.assertEqual((self.retained, Chain.transitions, self.compiled), ([], [], []))

    def test_a_missing_handoff_or_input_failure_names_only_the_phase(self):
        with self.assertRaises(runner.PlatformReviewFailure) as caught:
            self.build(fail='inputs')
        self.assertEqual(str(caught.exception), 'inputs')
        self.assertEqual((self.retained, Chain.transitions), ([], []))
        del self.store.client.objects['environments/%s/chains/chain-1/hosts/deploy/1/hosts/main.kubeconfig' % self.env]
        with self.assertRaises(runner.PlatformReviewFailure) as caught:
            self.build()
        self.assertEqual(str(caught.exception), 'inputs')


if __name__ == '__main__':
    unittest.main()
