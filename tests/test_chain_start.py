"""Tests for starting a fresh chain with ownership and durable state."""
import datetime as dt
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_ownership
import chain_start
import kit_environments as ke

NOW = dt.datetime(2026, 11, 17, 12, 0, tzinfo=dt.timezone.utc)
SHA = 'a' * 40


class Store:
    client, bucket, account_id = object(), 'bucket', '123456789012'
    kms_key_arn = 'arn:aws:kms:ap-south-1:123456789012:key/k'
    storage_protection_verifier = staticmethod(lambda: True)

    def __init__(self, record):
        self.record = record

    def read(self, authorization_id):
        return self.record, 'v1', 'd'


class Ownership:
    def __init__(self, fail=False):
        self.calls, self.fail = [], fail

    def acquire(self, **kwargs):
        if self.fail:
            raise chain_ownership.OwnershipConflict('held')
        self.calls.append(kwargs)


class State:
    created = []
    fail = False

    def __init__(self, *args, **kwargs):
        pass

    def create(self, chain_id, generation, revision):
        if State.fail:
            raise ValueError('boom')
        State.created.append((chain_id, generation, revision))
        return 'etag', 'ver'


class ChainStartTests(unittest.TestCase):
    def setUp(self):
        State.created, State.fail = [], False
        self.config = ke.load()
        self.env = next(iter(self.config['environments']))
        registered = ke.environment(self.env, self.config)
        path = KIT / 'sandbox-kit.config.json'
        self.record = dispatch.build_authorization(
            environment=self.env, lifecycle_scope='deploy-and-verify', actor='operator',
            repository=self.config['github']['repository'],
            ref='refs/heads/' + self.config['github']['branch'], commit=SHA, run_id='555',
            config_bytes=path.read_bytes(), lock_digests=dispatch._lock_digests(KIT),
            profile=registered['profile'], capabilities=dispatch._capabilities(self.env, self.config),
            public_applications=registered['public_applications'], now=NOW)
        self.actions = {'repository': self.config['github']['repository'],
                        'ref': 'refs/heads/' + self.config['github']['branch'], 'sha': SHA,
                        'actor': 'operator', 'triggering_actor': 'operator'}

    def run_start(self, ownership=None, record=None, actions=None, **kw):
        kw.setdefault('read_other', lambda environment, config: 'released')
        return chain_start.start(
            self.env, 'chain-555', lifecycle_scope='deploy-and-verify', run_id='555',
            actions=actions or self.actions, store=Store(record or self.record),
            ownership=ownership or Ownership(), state_factory=State, generation='gen-1', now=NOW, **kw)

    def test_acquires_ownership_then_creates_state(self):
        owner = Ownership()
        result = self.run_start(ownership=owner)
        self.assertEqual(result['chain_id'], 'chain-555')
        self.assertEqual(owner.calls[0]['deployment_generation'], 'gen-1')
        self.assertEqual(State.created, [('chain-555', 'gen-1', SHA)])

    def test_held_environment_creates_no_state(self):
        with self.assertRaises(chain_start.StartFailure) as caught:
            self.run_start(ownership=Ownership(fail=True))
        self.assertEqual(str(caught.exception), 'ownership_acquire')
        self.assertEqual(State.created, [])

    def test_state_failure_keeps_ownership_for_reconciliation(self):
        owner = Ownership()
        State.fail = True
        with self.assertRaises(chain_start.StartFailure) as caught:
            self.run_start(ownership=owner)
        self.assertEqual(str(caught.exception), 'state_create')
        self.assertEqual(len(owner.calls), 1)

    def test_other_run_actor_or_expired_authorization_is_refused(self):
        for actions in ({**self.actions, 'actor': 'intruder'}, {**self.actions, 'sha': 'b' * 40}):
            owner = Ownership()
            with self.subTest(actions=actions), self.assertRaises(chain_start.StartFailure):
                self.run_start(ownership=owner, actions=actions)
            self.assertEqual(owner.calls, [])
        late = NOW + dt.timedelta(days=30)
        with self.assertRaises(chain_start.StartFailure):
            chain_start.start(self.env, 'chain-555', lifecycle_scope='deploy-and-verify', run_id='555',
                              actions=self.actions, store=Store(self.record), ownership=Ownership(),
                              state_factory=State, generation='gen-1', now=late, read_other=lambda environment, config: 'none')

    def test_every_other_registered_environment_must_hold_nothing_before_ownership_is_taken(self):
        asked = []
        for answer in ('none', 'released'):
            owner = Ownership()
            self.run_start(ownership=owner, read_other=lambda environment, config: asked.append(environment) or answer)
            self.assertEqual(len(owner.calls), 1)
        self.assertEqual(set(asked), set(self.config['environments']) - {self.env})
        other = sorted(set(self.config['environments']) - {self.env})[0]

        def unreadable(environment, config):
            raise OSError('AccessDenied secret-detail')
        for read_other, code in ((lambda e, c: 'held', 'other_environment_deployed:'), (lambda e, c: '', 'other_environment_deployed:'),
                                 (unreadable, 'other_environment_unreadable:')):
            owner = Ownership()
            State.created = []
            with self.assertRaises(chain_start.StartFailure) as caught:
                self.run_start(ownership=owner, read_other=read_other)
            self.assertEqual(str(caught.exception), code + other)
            self.assertEqual((owner.calls, State.created), ([], []))

    def test_the_other_environment_is_read_under_its_own_role_with_no_inherited_credentials_and_no_token_on_the_command_line(self):
        other = sorted(set(self.config['environments']) - {self.env})[0]
        seen = {}

        def run(argv, env, **kwargs):
            seen.update(argv=argv, env=dict(env), token=Path(env['AWS_WEB_IDENTITY_TOKEN_FILE']).read_text(),
                        mode=Path(env['AWS_WEB_IDENTITY_TOKEN_FILE']).stat().st_mode & 0o777)
            return subprocess.CompletedProcess(argv, 0, 'noise\n' + json.dumps({'environment': other, 'deployment': 'held'}) + '\n', '')
        inherited = {'AWS_ACCESS_KEY_ID': 'a', 'AWS_SECRET_ACCESS_KEY': 'b', 'AWS_SESSION_TOKEN': 'c', 'AWS_PROFILE': 'p', 'PATH': '/bin'}
        self.assertEqual(chain_start.read_other_deployment(other, self.config, env=inherited, run=run, token=lambda env: 'oidc-token'), 'held')
        self.assertEqual(seen['argv'][-3:], ['owner', '--environment', other])
        self.assertNotIn('oidc-token', ' '.join(seen['argv']))
        self.assertEqual((seen['token'], seen['mode']), ('oidc-token', 0o600))
        self.assertEqual(seen['env']['AWS_ROLE_ARN'], ke.identifiers(other, self.config)['role_arn'])
        self.assertFalse([name for name in ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN', 'AWS_PROFILE') if name in seen['env']])
        self.assertFalse(Path(seen['env']['AWS_WEB_IDENTITY_TOKEN_FILE']).exists())
        with mock.patch('sys.stderr', io.StringIO()) as errors, self.assertRaises(ValueError):
            chain_start.read_other_deployment(other, self.config, env=inherited, token=lambda env: 't',
                                              run=lambda argv, **k: subprocess.CompletedProcess(argv, 2, '', 'usage: x\nx: error: Failed closed (AccessDenied).\n'))
        self.assertIn('failed (exit 2): x: error: Failed closed (AccessDenied).', errors.getvalue())
        for stdout, code in (('', 1), (json.dumps({'environment': self.env, 'deployment': 'none'}), 0), (json.dumps({'environment': other}), 0), ('not json', 0)):
            with self.subTest(stdout=stdout), self.assertRaises(Exception):
                chain_start.read_other_deployment(other, self.config, env=inherited, token=lambda env: 't',
                                                  run=lambda argv, **k: subprocess.CompletedProcess(argv, code, stdout, ''))

    def test_the_token_request_is_the_jobs_own_for_the_aws_audience(self):
        class Response(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False
        seen = []

        def opener(request, timeout):
            seen.append((request.full_url, request.headers['Authorization']))
            return Response(b'{"value": "jwt"}')
        env = {'ACTIONS_ID_TOKEN_REQUEST_URL': 'https://example.invalid/token?x=1', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN': 'request-token'}
        self.assertEqual(chain_start._web_identity_token(env, opener), 'jwt')
        self.assertEqual(seen, [('https://example.invalid/token?x=1&audience=sts.amazonaws.com', 'bearer request-token')])

    def test_starts_take_turns_across_the_repository_in_the_one_job_every_starting_workflow_uses(self):
        import workflow_graph
        workflows = KIT / '.github/workflows'
        job = workflow_graph.load(workflows / 'sandbox-kit-unattended-chain.yml')['jobs']['start']
        self.assertEqual(job['concurrency'], {'group': 'sandbox-kit-acquire-${{ github.repository }}', 'cancel-in-progress': False})
        self.assertIn('chain_start.py', job['steps'][-1]['run'])
        callers = [p.name for p in workflows.glob('*.yml') if 'chain_start.py' in p.read_text()]
        self.assertEqual(callers, ['sandbox-kit-unattended-chain.yml'])
        for name in ('sandbox-kit-orchestrator.yml', 'sandbox-kit-orchestrator-dev-0-to-n.yml', 'sandbox-kit-orchestrator-hackathon-hold.yml'):
            if name == 'sandbox-kit-orchestrator.yml' or (workflows / name).is_file():
                self.assertEqual(workflow_graph.load(workflows / name)['jobs']['start']['uses'], './.github/workflows/sandbox-kit-unattended-chain.yml', name)

    def test_generation_is_a_fresh_valid_token(self):
        a, b = chain_start.new_generation(), chain_start.new_generation()
        self.assertNotEqual(a, b)
        self.assertRegex(a, r'gen-[0-9a-f]{16}\Z')


if __name__ == '__main__':
    unittest.main()
