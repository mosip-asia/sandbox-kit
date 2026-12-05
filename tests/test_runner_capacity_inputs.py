import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
import runner_capacity_inputs as runner
import kit_environments as ke


class Store:
    def __init__(self, scope, environment):
        self.bucket, self.account_id = scope['bucket'], scope['account']
        self.prefix = 'environments/' + environment + '/generations/g1/generated-secrets/'
        self.value = None
    def _versioning(self): pass
    def _key(self, name): return self.prefix + name
    def _history(self, key): return [('Versions', 'v1', True)] if self.value else []
    def read(self, name): return self.value, 'v1'
    def create_or_read(self, name, value):
        if self.value is None: self.value = value
        return self.value, 'v1'


class RunnerCapacityTests(unittest.TestCase):
    def setUp(self):
        self.config = ke.load()
        self.environment = next(iter(self.config['environments']))
        self.scope = ke.operation_scope(self.environment, self.config)
        self.store = Store(self.scope, self.environment)
        base = self.config['shared_base']['id']
        self.state = {'outputs': {'contract': {'type': 'object', 'value': {
            'shared_base_id': base, 'state_key': 'shared/%s/base/terraform.tfstate' % base,
            'resource_handoff': {'shared_base_id': base, 'vpc_id': 'vpc-0123456789abcdef0',
                                 'private_subnet_ids': {'0': 'subnet-0123456789abcdef0'}}}}}}
        scope = self.scope
        class STS:
            def get_caller_identity(self):
                return {'Account': scope['account'], 'Arn': 'arn:aws:sts::' + scope['account'] + ':assumed-role/' + scope['role_arn'].rsplit('/', 1)[-1] + '/session'}
        class S3:
            meta = type('Meta', (), {'region_name': scope['region']})()
            def get_object(inner, **kwargs):
                self.assertEqual(kwargs['ExpectedBucketOwner'], scope['account'])
                return {'Body': io.BytesIO(json.dumps(self.state).encode())}
        class EC2:
            meta = type('Meta', (), {'region_name': scope['region']})()
            def describe_subnets(inner, **kwargs):
                return {'Subnets': [{'SubnetId': kwargs['SubnetIds'][0], 'VpcId': 'vpc-0123456789abcdef0',
                                    'State': 'available', 'AvailabilityZone': self.config['network']['availability_zones'][0]}]}
        self.sts, self.s3, self.ec2 = STS(), S3(), EC2()
        clients = {'sts': self.sts, 's3': self.s3, 'ec2': self.ec2}
        class Session:
            def client(inner, name, region_name):
                return clients[name]
        self.session = Session()

    def test_reuses_key_across_preparations(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory) / 'one', Path(directory) / 'two']
            for path in paths:
                self.assertEqual(runner.prepare(self.environment, self.config, self.store, self.session, '0', path, protected_bucket=self.store.bucket, deployment_generation='g1'), 'v1')
            self.assertEqual(json.loads(paths[0].read_text()), json.loads(paths[1].read_text()))
            with patch.object(runner, '_keypair', side_effect=AssertionError('must reuse')):
                runner.retained_public_key(self.store)

    def test_separate_protected_bucket_and_generation_binding(self):
        self.store.bucket = 'protected-secrets-bucket'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'out'
            with self.assertRaises(ValueError):
                runner.prepare(self.environment, self.config, self.store, self.session, '0', path,
                               protected_bucket=self.store.bucket, deployment_generation='other')
            self.assertFalse(path.exists())
            runner.prepare(self.environment, self.config, self.store, self.session, '0', path,
                           protected_bucket='protected-secrets-bucket', deployment_generation='g1')
            self.assertTrue(path.exists())

    def test_state_contract_sensitivity_is_normalized_and_sensitive_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'ok'
            original_generate = runner.machines.generate
            with patch.object(runner.machines, 'generate', wraps=original_generate) as generate:
                runner.prepare(self.environment, self.config, self.store, self.session, '0', path,
                               protected_bucket=self.store.bucket, deployment_generation='g1')
            self.assertIs(generate.call_args.args[2]['contract']['sensitive'], False)
            self.assertNotIn('sensitive', self.state['outputs']['contract'])
            for value in (True, None, 'false'):
                self.state['outputs']['contract']['sensitive'] = value
                with self.subTest(value=value), patch.object(runner, 'retained_public_key', side_effect=AssertionError('must not generate')):
                    with self.assertRaises(ValueError):
                        runner.prepare(self.environment, self.config, self.store, self.session, '0', Path(directory) / 'bad',
                                       protected_bucket=self.store.bucket, deployment_generation='g1')

    def test_identity_and_subnet_fail_closed_before_key_generation(self):
        self.sts.get_caller_identity = lambda: {'Account': '000000000000', 'Arn': ''}
        with tempfile.TemporaryDirectory() as directory, patch.object(runner, '_keypair', side_effect=AssertionError('must not generate')):
            with self.assertRaises(ValueError):
                runner.prepare(self.environment, self.config, self.store, self.session, '0', Path(directory) / 'out', protected_bucket=self.store.bucket, deployment_generation='g1')

    def test_public_selection_is_deferred_to_its_reviewed_lifecycle(self):
        handoff = self.state['outputs']['contract']['value']['resource_handoff']
        handoff['public_subnet_ids'] = {'0': 'subnet-' + '1' * 17, '1': 'subnet-' + '2' * 17}
        handoff['private_subnet_ids']['1'] = 'subnet-' + '3' * 17
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(runner, 'verify_public_network', side_effect=AssertionError('capacity must not plan public entry')) as verify:
            path = Path(directory) / 'out'
            runner.prepare(self.environment, self.config, self.store, self.session, '0', path,
                           protected_bucket=self.store.bucket, deployment_generation='g1')
            verify.assert_not_called()
            self.assertNotIn('public_entry', json.loads(path.read_text()),
                             'ordinary capacity must defer public-entry resources to their reviewed lifecycle')


if __name__ == '__main__': unittest.main()
