"""Tests for browser-start authorization scope construction."""
import datetime as dt
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization
sys.path.insert(0, str(Path(__file__).resolve().parent))
import operator_stub
import chain_authorization_dispatch as dispatch
import kit_environments as ke
sys.path.insert(0, str(Path(__file__).resolve().parent))
from rdi_public_config import rdi_public

RDI = ke.reference()['id']

NOW = dt.datetime(2026, 11, 16, 12, 0, tzinfo=dt.timezone.utc)


def build(env, lifecycle):
    config = rdi_public(ke.load())
    registered = ke.environment(env, config)
    locks = {'upstream_lock': 'a' * 64, 'terraform_bootstrap_lock': 'b' * 64}
    return dispatch.build_authorization(
        environment=env, lifecycle_scope=lifecycle, actor='operator',
        repository=config['github']['repository'], ref='refs/heads/main',
        commit='c' * 40, run_id='123456789', config_bytes=b'{}',
        lock_digests=locks, profile=registered['profile'],
        capabilities=dispatch._capabilities(env, config), now=NOW,
        public_applications=registered['public_applications'])


class ChainAuthorizationDispatchTests(unittest.TestCase):
    def test_a_hackathon_environment_that_selected_public_access_gets_the_entry_stage(self):
        stages = dispatch._profile_stages({'completion_mode': 'retain', 'public_applications': ['register-id', 'iam']}, 'hackathon')
        self.assertEqual(stages['public-entry'], ['cleanup', 'deploy', 'plan'])
        plain = dispatch._profile_stages({'completion_mode': 'retain', 'public_applications': []}, 'hackathon')
        self.assertNotIn('public-entry', plain)

    def test_smoke_authorization_only_grants_public_entry_stages(self):
        smoke = build(RDI, dispatch.SMOKE_SCOPE)
        self.assertEqual(smoke['stages'], {'public-entry': ['cleanup', 'deploy', 'plan']})
        self.assertEqual(smoke['environments'][RDI]['capabilities'], [])
        with self.assertRaisesRegex(ValueError, 'selected public access'):
            build('hackathon-small', dispatch.SMOKE_SCOPE)

    def test_public_entry_scope_is_authorized_only_for_the_two_registered_apps(self):
        exact = dispatch._profile_stages({'completion_mode': 'retain',
                                          'public_applications': ['register-id', 'iam']}, 'rdi-reference')
        self.assertEqual(exact['public-entry'], ['cleanup', 'deploy', 'plan'])
        for applications in ([], ['register-id'], ['register-id', 'iam', 'admin']):
            stages = dispatch._profile_stages({'completion_mode': 'retain',
                                               'public_applications': applications}, 'rdi-reference')
            self.assertNotIn('public-entry', stages)
        reversed_apps = dispatch._profile_stages({'completion_mode': 'retain',
                                                  'public_applications': ['iam', 'register-id']}, 'rdi-reference')
        self.assertEqual(reversed_apps['public-entry'], ['cleanup', 'deploy', 'plan'])

    def test_browser_dispatch_persists_only_after_authenticated_actor_check(self):
        config = ke.load()
        actor_id = operator_stub.OPERATOR
        event = {'sender': {'login': 'operator', 'id': actor_id},
                 'repository': {'full_name': config['github']['repository']}}
        with tempfile.TemporaryDirectory() as directory:
            event_path = Path(directory) / 'event.json'
            event_path.write_text(json.dumps(event))
            values = {
                'GITHUB_EVENT_PATH': str(event_path), 'GITHUB_REPOSITORY': config['github']['repository'],
                'GITHUB_REF': 'refs/heads/main', 'GITHUB_EVENT_NAME': 'workflow_dispatch',
                'GITHUB_ACTOR': 'operator', 'GITHUB_ACTOR_ID': str(actor_id),
                'GITHUB_TRIGGERING_ACTOR': 'operator', 'GITHUB_TOKEN': 'fixture-token',
                'GITHUB_SHA': 'c' * 40, 'GITHUB_RUN_ID': '123456789',
            }
            recorded = {}

            class Store:
                def create(self, authorization, context, now):
                    recorded.update(authorization=authorization, context=context, now=now)
                    return {'version_id': 'version-1'}

            with patch.object(dispatch, 'authorization_store', return_value=Store()), patch.object(dispatch, 'temporary_handoff_lineage', return_value=[]), \
                    operator_stub.granting(operator_stub.Repository(operator=actor_id)):
                result = dispatch.persist('hackathon-small', 'deploy-and-verify',
                                         environment_vars=values, now=NOW)
                first = dict(recorded)
                # The reference profile is wired into the browser flow: its dispatch is authenticated and persisted like any other.
                reference = dispatch.persist(RDI, 'deploy-and-verify', environment_vars=values, now=NOW)
                self.assertEqual(recorded['authorization']['environments'].keys(), {RDI})
                self.assertEqual(recorded['authorization']['environments'][RDI]['profile'], 'rdi-reference')
                self.assertEqual(reference['authorization_id'], 'chain-123456789')
                # A profile that is ever listed as unsupported is still refused before anything is stored or any AWS call.
                recorded.clear()
                with patch.object(dispatch, 'BROWSER_FLOW_UNSUPPORTED', {'rdi-reference': 'not wired'}):
                    with self.assertRaises(dispatch.DispatchFailure) as refused:
                        dispatch.persist(RDI, 'deploy-and-verify', environment_vars=values, now=NOW)
                self.assertIn('profile_not_supported_by_browser_flow', str(refused.exception))
                self.assertEqual(recorded, {})
                recorded.update(first)
        self.assertEqual(result['authorization_id'], 'chain-123456789')
        self.assertEqual(recorded['context'], {'actor': 'operator', 'repository': config['github']['repository'],
                                               'ref': 'refs/heads/main', 'permitted': True})
        self.assertEqual(recorded['authorization']['commit'], 'c' * 40)
        self.assertEqual(recorded['authorization']['completion_mode'], 'retain')

    def test_retain_scope_matches_profile_sequence_and_has_no_browser_journey(self):
        auth = build(RDI, 'deploy-and-verify')
        self.assertEqual(auth['completion_mode'], 'retain')
        self.assertEqual(set(auth['environments']), {RDI})
        self.assertEqual(set(auth['stages']),
                         {'capacity', 'public-entry', 'hosts', 'observation', 'rancher', 'platform', 'mosip', 'verify'})
        self.assertEqual(auth['stages']['public-entry'], ['cleanup', 'deploy', 'plan'])
        self.assertEqual(auth['environments'][RDI]['profile'], 'rdi-reference')
        self.assertIn('journey', auth['stages']['verify'])      # the eSignet journey, not a browser sign-in
        self.assertNotIn('vpn-journey', auth['stages'])
        self.assertNotIn('teardown', auth['stages'])
        request = {key: value for key, value in auth.items()
                   if key not in ('recovery_limit', 'issued_at', 'expires_at')}
        request['recovery_attempt'] = 0
        context = {'actor': 'operator', 'repository': auth['repository'],
                   'ref': auth['ref'], 'permitted': True}
        chain_authorization.validate(auth, request, context, NOW)

    def test_rancher_may_be_planned_but_still_has_no_other_new_action_and_selection_is_unchanged(self):
        reference = build(RDI, 'deploy-and-verify')
        self.assertEqual(reference['stages']['rancher'], ['deploy', 'plan', 'recover'])
        self.assertEqual(reference['stages']['observation'], ['deploy', 'plan', 'recover'])
        selection = build('hackathon-small', 'deploy-and-verify')
        self.assertNotIn('rancher', selection['stages'])
        self.assertEqual(selection['stages']['platform'], ['deploy', 'plan', 'recover'])

    def test_rehearsal_scope_defaults_to_lifecycle_without_esignet(self):
        auth = build('hackathon-small', 'rehearsal-and-teardown')
        self.assertEqual(auth['completion_mode'], 'rehearsal')
        self.assertEqual(set(auth['stages']),
                         {'capacity', 'hosts', 'platform', 'mosip', 'verify', 'pause', 'resume', 'teardown', 'audit'})
        self.assertEqual(set(auth['stages']['teardown']), {'teardown', 'delete-data', 'plan'})
        self.assertIn('interrupted-resume-test', auth['stages']['pause'])
        self.assertNotIn('esignet', auth['environments']['hackathon-small']['capabilities'])
        self.assertIn('journey', auth['stages']['verify'])
        self.assertNotIn('vpn-journey', auth['stages'])

    def test_esignet_is_added_only_when_the_environment_opts_in(self):
        config = ke.load()
        config['environments']['hackathon-small']['optional_groups']['esignet'] = True
        with patch('chain_authorization_dispatch.ke.load', return_value=config):
            capabilities = dispatch._capabilities('hackathon-small', config)
        self.assertIn('esignet', capabilities)
        auth = dispatch.build_authorization(environment='hackathon-small', lifecycle_scope='rehearsal-and-teardown',
                          actor='operator', repository=config['github']['repository'], ref='refs/heads/main',
                          commit='c'*40, run_id='123456789', config_bytes=b'{}', lock_digests={'lock':'a'*64},
                          profile='hackathon', capabilities=capabilities, now=NOW)
        self.assertEqual(auth['stages']['esignet-journey'], ['journey'])

    def test_expiry_and_source_digests_are_bound(self):
        auth = build(RDI, 'deploy-and-verify')
        self.assertEqual(auth['expires_at'], '2026-11-19T12:00:00Z')
        self.assertEqual(auth['config_sha256'], hashlib.sha256(b'{}').hexdigest())
        self.assertEqual(auth['lock_sha256'], {'upstream_lock': 'a' * 64,
                                               'terraform_bootstrap_lock': 'b' * 64})

    def test_persisted_record_must_match_run_config_and_lifecycle_scope(self):
        config = ke.load()
        config_path = KIT / 'sandbox-kit.config.json'
        env = RDI
        registered = ke.environment(env, config)
        auth = dispatch.build_authorization(
            environment=env, lifecycle_scope='deploy-and-verify', actor='operator',
            repository=config['github']['repository'], ref='refs/heads/main', commit='c' * 40,
            run_id='123456789', config_bytes=config_path.read_bytes(),
            lock_digests=dispatch._lock_digests(KIT), profile=registered['profile'],
            capabilities=dispatch._capabilities(env, config),
            public_applications=registered['public_applications'], now=NOW)
        actions = {'repository': config['github']['repository'], 'ref': 'refs/heads/main',
                   'sha': 'c' * 40, 'actor': 'operator', 'triggering_actor': 'operator'}
        self.assertTrue(dispatch.validate_current_scope(
            auth, environment=env, lifecycle_scope='deploy-and-verify', actions=actions,
            run_id='123456789', config=config, config_path=config_path, now=NOW))
        for changed in ({'sha': 'd' * 40}, {'ref': 'refs/heads/other'}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                dispatch.validate_current_scope(
                    auth, environment=env, lifecycle_scope='deploy-and-verify',
                    actions={**actions, **changed}, run_id='123456789', config=config,
                    config_path=config_path, now=NOW)
        with self.assertRaises(ValueError):
            dispatch.validate_current_scope(
                auth, environment=env, lifecycle_scope='rehearsal-and-teardown', actions=actions,
                run_id='123456789', config=config, config_path=config_path, now=NOW)

    def test_invalid_scope_and_run_identity_are_refused(self):
        base = dict(environment=RDI, actor='operator', repository='org/repo',
                    ref='refs/heads/main', commit='c' * 40, config_bytes=b'{}',
                    lock_digests={'upstream_lock': 'a' * 64}, profile='rdi-reference',
                    capabilities=[], now=NOW)
        for lifecycle, run_id in (('all', '123'), ('deploy-and-verify', 'bad-id')):
            with self.subTest(lifecycle=lifecycle, run_id=run_id), self.assertRaises(ValueError):
                dispatch.build_authorization(**base, lifecycle_scope=lifecycle, run_id=run_id)

    def test_storage_verifier_cloud_calls_carry_the_registered_region(self):
        seen = []

        class S3:
            def get_bucket_encryption(self, **kwargs):
                return {'ServerSideEncryptionConfiguration': {'Rules': [{'ApplyServerSideEncryptionByDefault': {
                    'KMSMasterKeyID': 'arn:aws:kms:ap-south-1:%s:key/abc' % ke.operation_scope(RDI, ke.load())['account']}}]}}

        def fake_read(*args, region):
            seen.append(region)
            return {}

        def verify(s3, iam, kms, sts, **kwargs):
            sts.get_caller_identity()
            return True

        config = ke.load()
        with patch.object(dispatch.protected_store_verifier, 'verify', verify), \
                patch.object(dispatch, 'aws_read', fake_read):
            store = dispatch.authorization_store(RDI, config, s3=S3())
            self.assertTrue(store.storage_protection_verifier())
        self.assertEqual(seen, [config['aws']['region']])


if __name__ == '__main__':
    unittest.main()


class TemporaryHandoffLineageGuard(unittest.TestCase):
    """The handoff-lock compatibility entry is for the held development environment only; a normal reference chain must never be authorized while it exists."""
    def values(self, directory, extra=None):
        config = ke.load()
        actor_id = operator_stub.OPERATOR
        event_path = Path(directory) / 'event.json'
        event_path.write_text(json.dumps({'sender': {'login': 'operator', 'id': actor_id}, 'repository': {'full_name': config['github']['repository']}}))
        return {'GITHUB_EVENT_PATH': str(event_path), 'GITHUB_REPOSITORY': config['github']['repository'], 'GITHUB_REF': 'refs/heads/main',
                'GITHUB_EVENT_NAME': 'workflow_dispatch', 'GITHUB_ACTOR': 'operator', 'GITHUB_ACTOR_ID': str(actor_id), 'GITHUB_TRIGGERING_ACTOR': 'operator',
                'GITHUB_TOKEN': 'fixture-token', 'GITHUB_SHA': 'c' * 40, 'GITHUB_RUN_ID': '123456789', **(extra or {})}

    def persist(self, environment, extra=None, lineage=({'generation': 'a' * 64, 'lock_sha256': 'b' * 64},)):
        created = []
        class Store:
            def create(self, authorization, context, now): created.append(authorization['id']); return {'version_id': 'v1'}
        with tempfile.TemporaryDirectory() as directory, patch.object(dispatch, 'authorization_store', return_value=Store()), \
                patch.object(dispatch, 'temporary_handoff_lineage', return_value=list(lineage)), \
                operator_stub.granting(operator_stub.Repository(operator=operator_stub.OPERATOR)):
            try:
                dispatch.persist(environment, 'deploy-and-verify', environment_vars=self.values(directory, extra), now=NOW)
                return 'persisted', created
            except dispatch.DispatchFailure as failure:
                return failure.phase, created

    def test_a_normal_reference_dispatch_is_refused_while_the_entry_exists(self):
        self.assertEqual(self.persist(RDI), ('temporary_handoff_lineage_present', []))

    def test_the_development_continuation_may_run_with_it(self):
        self.assertEqual(self.persist(RDI, {'KIT_DEV_RECOVERY_LIMIT': '15'}), ('persisted', ['chain-123456789']))

    def test_a_normal_dispatch_is_allowed_once_the_entry_is_gone(self):
        self.assertEqual(self.persist(RDI, lineage=()), ('persisted', ['chain-123456789']))

    def test_hackathon_is_not_blocked_by_an_entry_that_is_inert_for_it(self):
        self.assertEqual(self.persist('hackathon-small'), ('persisted', ['chain-123456789']))

    def test_the_lineage_is_read_from_the_lock_and_malformed_values_count_as_present(self):
        for value, expected in (({}, []), (None, []), ([], []), ([1], [1]), ({'x': 1}, [{'x': 1}]), ('text', ['text'])):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as directory:
                prep = {} if value is None else {'handoff_lock_lineage': value}
                (Path(directory) / 'upstream-lock.json').write_text(json.dumps({'reference_execution_preparation': prep}))
                self.assertEqual(dispatch.temporary_handoff_lineage(Path(directory)), expected)
        self.assertEqual(dispatch.temporary_handoff_lineage(), json.loads((KIT / 'upstream-lock.json').read_text())['reference_execution_preparation'].get('handoff_lock_lineage', []))
