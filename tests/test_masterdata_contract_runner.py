"""Focused tests for cache-first runner behavior, without cloud or runtime calls."""
import json
import contextlib
import io
from pathlib import Path
import sys
import tempfile
import types
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
import masterdata_contract_runner as runner


def setUpModule():
    # These tests call the script's `main`, which configures the process-wide masking switch from the lab configuration (allow_sensitive_debug_logs: true). They
    # assume the protected default, so the switch is held there for this module and nothing leaks into the tests that follow.
    import unittest.mock
    import credential_redaction
    patcher = unittest.mock.patch.object(credential_redaction, 'configure_or_protected', return_value=False)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)
    credential_redaction.set_sensitive_debug(False)


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.lock = Path(self.temp.name) / 'lock.json'
        self.lock.write_bytes(b'{}')
        self.binding = {'schema_version': 1}
        self.prefix = 's3://bucket/ci/cache'
        self.path = 's3://bucket/ci/cache/masterdata-contract/v1/key'
        self.owner = '123456789012'
        self.kms = 'arn:aws:kms:us-east-1:123456789012:key/abcd-1234'

    def test_short_error_masks_live_credentials_and_bounds_the_detail(self):
        detail = 'AWS request failed with raw-secret ' + ('x' * 200)
        with patch.dict('os.environ', {'AWS_SECRET_ACCESS_KEY': 'raw-secret'}):
            message = runner._short_error(ValueError(detail))
        self.assertIn('ValueError:', message)
        self.assertNotIn('raw-secret', message)
        self.assertLessEqual(len(message.split(': ', 1)[1]), 160)

    def test_cache_hit_returns_verified_value_without_building(self):
        keys = [runner.cache._key(self.path, name) for name in ('binding.json', 'contract.json')]
        result = SimpleNamespace(returncode=0, stdout=json.dumps({'IsTruncated': False, 'Versions': [
            {'Key': key, 'VersionId': 'v1', 'IsLatest': True} for key in keys]}).encode(), stderr=b'')
        with patch.object(runner.cache, 'binding', return_value=self.binding), \
             patch.object(runner.cache, 's3_prefix', return_value=self.path), \
             patch.object(runner.cache.subprocess, 'run', return_value=result), \
             patch.object(runner.cache, 'read_s3', return_value=b'verified') as read:
            value = runner.contract_for_runner(
                kit='kit', lock_path=self.lock, staged_source='source', postgres_source='postgres',
                cache_prefix=self.prefix, expected_bucket_owner=self.owner, kms_key_arn=self.kms,
                build_contract=lambda *args: self.fail('unexpected build'))
        self.assertEqual(value, b'verified')
        read.assert_called_once()

    def test_cache_miss_builds_privately_then_publishes_and_reads_back(self):
        missing = SimpleNamespace(returncode=0, stdout=b'{"IsTruncated":false,"Versions":[]}', stderr=b'')
        built = []

        def build(source, lock, output):
            built.append((source, lock, output.stat().st_mode & 0o777))
            (output / 'masterdata-contract.json').write_bytes(b'contract')

        with patch.object(runner.cache, 'binding', return_value=self.binding), \
             patch.object(runner.cache, 's3_prefix', return_value=self.path), \
             patch.object(runner.cache.subprocess, 'run', return_value=missing), \
             patch.object(runner.cache, 'make_record') as validate, \
             patch.object(runner.cache, 'publish_s3') as publish, \
             patch.object(runner.cache, 'read_s3', return_value=b'contract') as read:
            value = runner.contract_for_runner(
                kit='kit', lock_path=self.lock, staged_source=Path('source'), postgres_source='pg',
                cache_prefix=self.prefix, expected_bucket_owner=self.owner, kms_key_arn=self.kms,
                build_contract=build)
        self.assertEqual(value, b'contract')
        self.assertEqual(built[0][2], 0o700)
        validate.assert_called_once_with(self.binding, b'contract')
        publish.assert_called_once_with(self.prefix, self.binding, b'contract',
                                        expected_bucket_owner=self.owner, kms_key_arn=self.kms)
        read.assert_called_once_with(self.prefix, self.binding,
                                     expected_bucket_owner=self.owner, kms_key_arn=self.kms)

    def test_empty_s3_version_response_is_a_cache_miss_without_cli_pagination(self):
        result = SimpleNamespace(returncode=0, stdout=b'{"IsTruncated":false,"Versions":[]}', stderr=b'')
        with patch.object(runner.cache.subprocess, 'run', return_value=result) as invoke:
            self.assertFalse(runner._cache_state(self.path, self.owner))
        self.assertIn('--no-paginate', invoke.call_args.args[0])

    def test_any_historical_overwrite_is_ambiguous(self):
        key = runner.cache._key(self.path, 'contract.json')
        listing = {'IsTruncated': False, 'Versions': [
            {'Key': key, 'VersionId': 'old', 'IsLatest': False},
            {'Key': key, 'VersionId': 'new', 'IsLatest': True},
            {'Key': runner.cache._key(self.path, 'binding.json'), 'VersionId': 'v1', 'IsLatest': True}]}
        with patch.object(runner.cache, 'binding', return_value=self.binding), \
             patch.object(runner.cache, 's3_prefix', return_value=self.path), \
             patch.object(runner.cache.subprocess, 'run', return_value=SimpleNamespace(
                 returncode=0, stdout=json.dumps(listing).encode(), stderr=b'')), \
             self.assertRaisesRegex(ValueError, 'failed during history_ambiguous'):
            runner.contract_for_runner(
                kit='kit', lock_path=self.lock, staged_source='source', postgres_source='pg',
                cache_prefix=self.prefix, expected_bucket_owner=self.owner, kms_key_arn=self.kms,
                build_contract=lambda *args: self.fail('ambiguous history must not build'))

    def test_non_missing_storage_error_fails_closed_without_build(self):
        failure = SimpleNamespace(returncode=1, stderr=b'{"Error":{"Code":"AccessDenied"}}')
        with patch.object(runner.cache, 'binding', return_value=self.binding), \
             patch.object(runner.cache, 's3_prefix', return_value=self.path), \
             patch.object(runner.cache.subprocess, 'run', return_value=failure), \
             self.assertRaisesRegex(ValueError, 'history_lookup \(AWS code AccessDenied\)'):
            runner.contract_for_runner(
                kit='kit', lock_path=self.lock, staged_source='source', postgres_source='pg',
                cache_prefix=self.prefix, expected_bucket_owner=self.owner, kms_key_arn=self.kms,
                build_contract=lambda *args: self.fail('unexpected build'))

    def test_ambiguous_cache_history_fails_closed(self):
        key = runner.cache._key(self.path, 'binding.json')
        listing = {'IsTruncated': False, 'Versions': [
            {'Key': key, 'VersionId': 'v1', 'IsLatest': False},
            {'Key': key, 'VersionId': 'v2', 'IsLatest': True}]}
        with patch.object(runner.cache, 'binding', return_value=self.binding), \
             patch.object(runner.cache, 's3_prefix', return_value=self.path), \
             patch.object(runner.cache.subprocess, 'run', return_value=SimpleNamespace(
                 returncode=0, stdout=json.dumps(listing).encode(), stderr=b'')), \
             self.assertRaisesRegex(ValueError, 'failed during history_ambiguous'):
            runner.contract_for_runner(
                kit='kit', lock_path=self.lock, staged_source='source', postgres_source='pg',
                cache_prefix=self.prefix, expected_bucket_owner=self.owner, kms_key_arn=self.kms,
                build_contract=lambda *args: self.fail('unexpected build'))

    def test_protected_store_scope_and_live_kms_are_verified(self):
        config = {'github': {'repository': 'owner/repo', 'branch': 'main'},
                  'aws': {'account_id': self.owner, 'region': 'us-east-1', 'state_bucket': 'state'},
                  'shared_base': {'id': 'base'}}
        ke = types.ModuleType('kit_environments')
        ke.load = lambda path=None: config
        ke.operation_scope = lambda env, cfg: {'account': self.owner, 'region': 'us-east-1'}
        ke.chain_store_bucket_name = lambda env, cfg: 'sbk-chain-test'
        ke.identifiers = lambda env, cfg: {'role_name': 'role'}
        verifier = types.ModuleType('protected_store_verifier')
        verifier.verify = unittest.mock.Mock(return_value=True)
        clients = {name: unittest.mock.MagicMock() for name in ('s3api', 'iam', 'kms', 'sts')}
        clients['sts'].get_caller_identity.return_value = {'Account': self.owner}
        clients['s3api'].get_bucket_encryption.return_value = {
            'ServerSideEncryptionConfiguration': {'Rules': [{
                'ApplyServerSideEncryptionByDefault': {'KMSMasterKeyID': self.kms}}]}}
        with patch.dict(sys.modules, {'kit_environments': ke, 'protected_store_verifier': verifier}), \
             patch.object(runner, '_CliClient', side_effect=lambda service, region: clients[service]):
            scope, bucket, kms_arn = runner._protected_store(
                'test', {'repository': 'owner/repo', 'ref': 'refs/heads/main'})
        self.assertEqual((scope['account'], bucket, kms_arn), (self.owner, 'sbk-chain-test', self.kms))
        self.assertEqual(verifier.verify.call_count, 2)
        self.assertNotIn('kms_key_arn', verifier.verify.call_args_list[0].kwargs)
        self.assertEqual(verifier.verify.call_args_list[1].kwargs['kms_key_arn'], self.kms)

    def test_adapter_invocation_uses_isolated_reviewed_container_flags(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, packages, output = root / 'source', root / 'packages', root / 'output'
            source.mkdir(mode=0o700); packages.mkdir(mode=0o700); output.mkdir(mode=0o700)

            def fake_run(command, **kwargs):
                produced = output.parent / 'adapter-work/rehearsal/consumer/masterdata-contract.json'
                produced.parent.mkdir(parents=True)
                produced.write_bytes(b'contract')
                self.assertIn('--network', command)
                self.assertIn('none', command)
                self.assertIn('--read-only', command)
                self.assertIn('--cap-drop', command)
                self.assertIn(runner.IMAGE, command)
                self.assertIs(kwargs['stdout'], runner.subprocess.DEVNULL)
                self.assertIs(kwargs['stderr'], runner.subprocess.DEVNULL)

            with patch.object(runner.subprocess, 'run', side_effect=fake_run):
                runner._build_with_locked_adapter(source, self.lock, output, packages=packages)
            self.assertEqual((output / 'masterdata-contract.json').read_bytes(), b'contract')

    def test_cli_reports_a_bounded_error_type_and_message(self):
        stderr = io.StringIO()
        with patch.dict('os.environ', {'GITHUB_ACTIONS': 'true'}), \
             patch.object(runner, '_protected_store', side_effect=ValueError('sensitive detail')), \
             contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
            runner.main(['--environment', 'sandboxkit'])
        self.assertIn('ValueError: sensitive detail', stderr.getvalue())
        self.assertIn('protected_store_check', stderr.getvalue())


if __name__ == '__main__':
    unittest.main()
