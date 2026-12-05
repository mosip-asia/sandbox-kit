"""Bounded execution rejects changed inputs, replacement and unscoped disposal."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/implementation'))
import kit_environments as ke

REFERENCE = ke.reference()['id']
DOMAIN = ke.reference()['domain']
from reference_runtime import Commands, SavedPlan, assert_plan, digest, read_bound, decode_json, graceful_run, _sensitive_plan_values
from reference_isolation import FIELDS, assert_isolation, assert_survivors


class Runtime(unittest.TestCase):
    def setUp(self):
        self.now = datetime.datetime(2026, 10, 20, tzinfo=datetime.timezone.utc)
        self.expiry = (self.now + datetime.timedelta(hours=1)).isoformat()
        self.guard = patch.dict(os.environ, KIT_OPERATION_GUARD='environment/' + REFERENCE)
        self.guard.start(); self.addCleanup(self.guard.stop)

    def commands(self, work, run):
        return Commands(Path(work).resolve(), self.expiry, REFERENCE, run=run, now=lambda: self.now)

    def plan(self, kind='helm_release', actions=None, tags=None):
        return {'resource_changes': [{'mode': 'managed', 'address': 'module.app.release', 'type': kind,
            'change': {'actions': actions or ['create'], 'before': {'tags': tags or {}}}}]}

    def test_three_day_review_preserves_command_timeouts_and_still_expires(self):
        deadline = self.now + datetime.timedelta(days=3)
        self.expiry = deadline.isoformat()
        calls = []
        def run(argv, **kwargs):
            calls.append(kwargs['timeout'])
            return types.SimpleNamespace(returncode=0, stdout=b'ok', stderr=b'')
        with tempfile.TemporaryDirectory() as directory:
            commands = self.commands(directory, run)
            self.assertEqual(commands.expiry, deadline)
            commands.invoke('ordinary', ['command'])
            commands.invoke('short', ['command'], timeout=90)
            self.assertEqual(calls, [1200, 90])
            self.now = deadline - datetime.timedelta(seconds=30)
            commands.invoke('near-expiry', ['command'])
            self.assertEqual(calls[-1], 30)
            self.now = deadline
            with self.assertRaisesRegex(ValueError, 'deadline expired'):
                commands.invoke('expired', ['command'])
            self.assertEqual(len(calls), 3)

    def test_review_rejects_past_naive_and_over_three_day_deadlines(self):
        for expiry in (self.now, self.now - datetime.timedelta(seconds=1),
                       self.now + datetime.timedelta(days=3, seconds=1),
                       (self.now + datetime.timedelta(days=3)).replace(tzinfo=None)):
            with self.subTest(expiry=expiry), tempfile.TemporaryDirectory() as directory:
                self.expiry = expiry.isoformat()
                with self.assertRaisesRegex(ValueError, 'within three days'):
                    self.commands(directory, lambda *args, **kwargs: self.fail('Must not execute'))

    def test_saved_plan_rechecks_binary_json_inputs_and_consumes_attempt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            plan = self.plan()
            files = {'tfvars': b'{}', 'plan': b'binary-fixture', 'json': json.dumps(plan).encode(), 'source': b'code'}
            for name, raw in files.items():
                (root / name).write_bytes(raw); (root / name).chmod(0o600)
            calls = []; timeouts = []
            def run(argv, **kwargs):
                calls.append(argv); timeouts.append(kwargs['timeout'])
                return types.SimpleNamespace(returncode=0, stdout=files['json'] if 'show' in argv else b'ok', stderr=b'')
            commands = self.commands(root, run)
            review = {'approved': True, 'authorization_id': 'synthetic-test-only', 'capacity_apply_allowed': False, 'apply_timeout_seconds': 3600,
                      'bound_files': [{'path': str(root / 'source'), 'sha256': digest(files['source']), 'private': True}],
                      'allowed_addresses': ['module.app.release']}
            for label, name in [('tfvars', 'tfvars'), ('plan', 'plan'), ('plan_json', 'json')]:
                review[label + '_path'] = str(root / name); review[label + '_sha256'] = digest(files[name])
            saved = SavedPlan(commands, root, review)
            saved.apply('apply')
            self.assertEqual(len(calls), 2)
            # The reviewed apply bound is still capped by the execution deadline.
            self.assertEqual(timeouts, [1200, 3600])
            with self.assertRaises(ValueError): saved.apply('apply')
            (root / 'source').write_bytes(b'changed')
            with self.assertRaises(ValueError): saved.verify()

    def test_plan_rejects_capacity_replacement_wrong_owner_and_shared_disposal(self):
        for plan in [self.plan('aws_instance'), self.plan(actions=['delete', 'create']), self.plan(actions=['delete'])]:
            with self.subTest(plan=plan), self.assertRaises(ValueError): assert_plan(plan, ['module.app.release'])
        with self.assertRaises(ValueError): assert_plan(self.plan(), ['wrong'])
        for owner in ['shared-sandbox-kit', 'other-sandbox-kit', None]:
            with self.assertRaises(ValueError):
                assert_plan(self.plan('aws_instance', ['delete'], {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': owner}), ['module.app.release'], disposal=True)
        assert_plan(self.plan('aws_instance', ['delete'], {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': REFERENCE + '-sandbox-kit'}), ['module.app.release'], disposal=True)

    def test_dns_disposal_only_deletes_the_environments_own_configured_records(self):
        owned = {'zone_id': 'ZONE0000000', 'names': {'hackathon-small.sandbox.fixture.invalid', '*.hackathon-small.sandbox.fixture.invalid'}}
        def record(**changes):
            before = dict({'type': 'A', 'zone_id': 'ZONE0000000', 'name': 'hackathon-small.sandbox.fixture.invalid'}, **changes)
            return {'resource_changes': [{'mode': 'managed', 'address': 'aws_route53_record.environment["apex"]', 'type': 'aws_route53_record',
                                          'change': {'actions': ['delete'], 'before': before}}]}
        with patch('reference_runtime.dns_records', return_value=owned):
            assert_plan(record(), ['aws_route53_record.environment["apex"]'], disposal=True, environment='hackathon-small')
            assert_plan(record(name='*.hackathon-small.sandbox.fixture.invalid.'), ['aws_route53_record.environment["apex"]'], disposal=True, environment='hackathon-small')
            for changes in ({'name': 'other.sandbox.fixture.invalid'}, {'zone_id': 'ZOTHER'}, {'type': 'CNAME'}):
                with self.subTest(changes), self.assertRaises(ValueError):
                    assert_plan(record(**changes), ['aws_route53_record.environment["apex"]'], disposal=True, environment='hackathon-small')
        with patch('reference_runtime.dns_records', return_value=None), self.assertRaises(ValueError):
            assert_plan(record(), ['aws_route53_record.environment["apex"]'], disposal=True, environment='hackathon-small')
        with patch('reference_runtime.dns_records', return_value=owned), self.assertRaises(ValueError):  # never in a normal plan
            assert_plan(record(), ['aws_route53_record.environment["apex"]'], environment='hackathon-small')

    def test_saved_disposal_uses_its_actual_environment_not_the_default(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            plan = self.plan('aws_instance', ['delete'], {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': 'second-sandbox-kit'})
            review = {'approved': True, 'authorization_id': 'fixture-only', 'capacity_apply_allowed': False,
                      'disposal': True, 'allowed_addresses': ['module.app.release']}
            for label, raw in [('tfvars', b'{}'), ('plan', b'fixture'), ('plan_json', json.dumps(plan).encode())]:
                path = root / label; path.write_bytes(raw); path.chmod(0o600)
                review[label + '_path'], review[label + '_sha256'] = str(path), digest(raw)
            review['bound_files'] = [{'path': review['tfvars_path'], 'sha256': review['tfvars_sha256'], 'private': True}]
            saved = SavedPlan(types.SimpleNamespace(environment='second'), root, review)
            saved.verify()
            plan['resource_changes'][0]['change']['before']['tags']['sandbox-kit-environment'] = REFERENCE + '-sandbox-kit'
            raw = json.dumps(plan).encode(); (root / 'plan_json').write_bytes(raw)
            review['plan_json_sha256'] = digest(raw)
            with self.assertRaises(ValueError): saved.verify()

    def test_untaggable_attachment_requires_both_owned_deleted_parents(self):
        tags = {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': REFERENCE + '-sandbox-kit'}
        rows = []
        for address, kind, identifier in [('host', 'aws_instance', 'i-owner'), ('disk', 'aws_ebs_volume', 'vol-owner')]:
            rows.append({'mode': 'managed', 'address': address, 'type': kind,
                         'change': {'actions': ['delete'], 'before': {'id': identifier, 'tags': tags}}})
        rows.append({'mode': 'managed', 'address': 'attachment', 'type': 'aws_volume_attachment',
                     'change': {'actions': ['delete'], 'before': {'instance_id': 'i-owner', 'volume_id': 'vol-owner'}}})
        assert_plan({'resource_changes': rows}, ['host', 'disk', 'attachment'], disposal=True)
        rows[-1]['change']['before']['volume_id'] = 'vol-shared'
        with self.assertRaises(ValueError):
            assert_plan({'resource_changes': rows}, ['host', 'disk', 'attachment'], disposal=True)

    def test_deadline_guard_timeout_failure_and_restart_are_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            calls = []
            def run(*args, **kwargs):
                calls.append(kwargs['timeout'])
                return types.SimpleNamespace(returncode=1, stdout=b'protected', stderr=b'error')
            commands = self.commands(directory, run)
            with self.assertRaises(RuntimeError): commands.invoke('phase', ['command'], timeout=99999)
            self.assertEqual(calls, [3600])
            restarted = self.commands(directory, run)
            with self.assertRaises(FileExistsError): restarted.invoke('phase', ['command'])
            self.now += datetime.timedelta(hours=2)
            with self.assertRaises(ValueError): commands.invoke('late', ['command'])
            self.assertEqual(len(calls), 1)
        with patch.dict(os.environ, KIT_OPERATION_GUARD='environment/wrong'):
            with tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError): self.commands(directory, run)

    def test_failed_command_reports_short_error_and_masks_sensitive_plan_values(self):
        plan = {
            'variables': {
                'app_password': {'sensitive': True, 'value': 'live-app-password'},
                'region': {'sensitive': False, 'value': 'ap-south-1'},
            },
            'resource_changes': [{
                'change': {
                    'before': None,
                    'before_sensitive': None,
                    'after': {'values': ['sensitive-chart-token', 'mosip-service']},
                    'after_sensitive': {'values': [True, False]},
                },
            }],
        }
        sensitive = _sensitive_plan_values(plan)
        self.assertEqual(set(sensitive), {'live-app-password', 'sensitive-chart-token'})
        error = ('Error: release failed for mosip-service\n'
                 'The server rejected credential live-app-password and token sensitive-chart-token\n')
        with tempfile.TemporaryDirectory() as directory:
            commands = self.commands(directory, lambda *a, **k: types.SimpleNamespace(
                returncode=1, stdout=b'', stderr=error.encode()))
            with self.assertRaisesRegex(RuntimeError, 'Error: release failed for mosip-service') as caught:
                commands.invoke('apply', ['terraform', 'apply'], diagnostic_values=sensitive)
            self.assertIn('<redacted>', str(caught.exception))
            self.assertNotIn('live-app-password', str(caught.exception))
            self.assertNotIn('sensitive-chart-token', str(caught.exception))

    def test_lost_guard_and_invalid_timeout_prevent_commands(self):
        with tempfile.TemporaryDirectory() as directory:
            calls = []
            commands = self.commands(directory, lambda *a, **k: calls.append(a))
            with patch.dict(os.environ, KIT_OPERATION_GUARD='environment/other'):
                with self.assertRaises(ValueError): commands.invoke('lost', ['command'])
            for timeout in (0, -1, float('inf'), float('nan'), True):
                with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                    commands.invoke('invalid', ['command'], timeout=timeout)
            self.assertEqual(calls, [])
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_timeout_interrupts_before_kill_and_keeps_partial_output(self):
        # A Terraform-like child that saves its work when interrupted.
        script = ('import signal,sys,time\n'
                  'def stop(*_):\n print("interrupted, state saved", flush=True); sys.exit(1)\n'
                  'signal.signal(signal.SIGINT, stop)\nprint("applying", flush=True)\ntime.sleep(60)\n')
        with self.assertRaises(subprocess.TimeoutExpired) as caught:
            graceful_run([sys.executable, '-c', script], timeout=1, grace=20)
        self.assertIn(b'interrupted, state saved', caught.exception.stdout)
        stubborn = 'import signal,time\nsignal.signal(signal.SIGINT, signal.SIG_IGN)\ntime.sleep(60)\n'
        with self.assertRaises(subprocess.TimeoutExpired):
            graceful_run([sys.executable, '-c', stubborn], timeout=1, grace=1)
        with tempfile.TemporaryDirectory() as directory:
            def run(argv, **kwargs):
                raise subprocess.TimeoutExpired(argv, kwargs['timeout'], output=b'partial apply log', stderr=b'')
            commands = self.commands(directory, run)
            with self.assertRaises(subprocess.TimeoutExpired): commands.invoke('apply', ['terraform'])
            self.assertEqual((Path(directory) / 'apply.stdout').read_bytes(), b'partial apply log')
            self.assertEqual(json.loads((Path(directory) / 'apply.json').read_text())['status'], 'timed-out')

    def test_protected_input_rejects_symlinks_permissions_and_changed_hash(self):
        with self.assertRaises(ValueError): decode_json(b'{"approved":false,"approved":true}')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(); path = root / 'input'; path.write_bytes(b'value'); path.chmod(0o600)
            self.assertEqual(read_bound(path, digest(b'value')), b'value')
            path.chmod(0o644)
            with self.assertRaises(ValueError): read_bound(path, digest(b'value'))
            path.chmod(0o600)
            link = root / 'link'; link.symlink_to(path)
            with self.assertRaises(ValueError): read_bound(link, digest(b'value'))
            with self.assertRaises(ValueError): read_bound(path, digest(b'changed'))

    def test_isolation_collisions_and_survivor_mutation_fail(self):
        def snapshot(name):
            row = {field: [name + '-' + field] for field in FIELDS}
            row.update(environment=name, state_keys=['environments/' + name + '/platform.tfstate'],
                       credential_fingerprints=[hashlib.sha256(name.encode()).hexdigest()])
            return row
        first, second = snapshot('first'), snapshot('second')
        assert_isolation(first, second)
        for field in FIELDS:
            bad = dict(second); bad[field] = first[field]
            with self.subTest(field=field), self.assertRaises(ValueError): assert_isolation(first, bad)
        before = {'second': second, 'shared': {'state': 'retained'}}
        assert_survivors(before, before, 'first', [])
        with self.assertRaises(ValueError): assert_survivors(before, {**before, 'shared': {}}, 'first', [])
        with self.assertRaises(ValueError): assert_survivors(before, before, 'first', ['volume'])


if __name__ == '__main__': unittest.main()
