"""Read-only preflight reports: no cloud credentials or mutation required."""
import json
import base64
import datetime as dt
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from orchestrator_preflight import AwsCliClient, managed_type_summary, report, run_checks, wireguard_config, CheckFailure
import kit_environments as ke

REFERENCE = ke.reference()['id']
sys.path.insert(0, str(Path(__file__).resolve().parent))
import operator_stub
import orchestrator_preflight as preflight
import chain_authorization_dispatch

KEY = base64.b64encode(b'a' * 32).decode()
def unavailable_aws(*args, **kwargs):
    raise RuntimeError('AWS unavailable in unit test')


def variant(env, **changes):
    """A config path whose environment `env` has `changes` applied on top of the shipped file (the shipped sandboxkit has eSignet and both
    CAPTCHAs off, so the on cases are stated explicitly here)."""
    config = json.loads((KIT / 'sandbox-kit.config.json').read_text())
    config['environments'][env].update(changes)
    directory = tempfile.mkdtemp(prefix='preflight-config-')
    path = Path(directory) / 'config.json'
    path.write_text(json.dumps(config))
    return path, config


WG = ('[Interface]\nAddress = 10.0.0.2/32\nPrivateKey = ' + KEY +
      '\nMTU = 1420\n[Peer]\nPublicKey = ' + KEY +
      '\nEndpoint = vpn.example.org:51820\nAllowedIPs = 10.0.0.0/16\nPersistentKeepalive = 25\n')


class PreflightTests(unittest.TestCase):
    def test_managed_state_diagnostic_reports_types_and_counts_only(self):
        summary = managed_type_summary([
            {'type': 'helm_release', 'name': 'sensitive-release', 'values': {'token': 'private'}, 'instances': [{}]},
            {'type': 'helm_release', 'name': 'another-private-release', 'instances': []},
            {'type': 'kubernetes_secret', 'name': 'private-secret', 'instances': [{}]},
            {'type': 'bad type', 'name': 'untrusted', 'instances': []},
        ])
        self.assertEqual(summary, 'managed_types=helm_release:2,kubernetes_secret:1,unknown:1,managed_instances=helm_release:1,kubernetes_secret:1,unknown:0')
        self.assertNotIn('sensitive-release', summary)
        self.assertNotIn('private', summary)

    def test_persisted_authorization_matches_dispatch_identity_scope_and_source(self):
        config = ke.load()
        env = next(iter(config['environments']))
        registered = ke.environment(env, config)
        now = dt.datetime(2026, 11, 16, 12, 0, tzinfo=dt.timezone.utc)
        config_path = KIT / 'sandbox-kit.config.json'
        auth = chain_authorization_dispatch.build_authorization(
            environment=env, lifecycle_scope='deploy-and-verify', actor='operator',
            repository=config['github']['repository'], ref='refs/heads/main', commit='a' * 40,
            run_id='12345', config_bytes=config_path.read_bytes(),
            lock_digests=chain_authorization_dispatch._lock_digests(KIT),
            profile=registered['profile'],
            capabilities=chain_authorization_dispatch._capabilities(env, config), public_applications=registered['public_applications'], now=now)
        actions = {'repository': config['github']['repository'], 'ref': 'refs/heads/main',
                   'sha': 'a' * 40, 'actor': 'operator', 'triggering_actor': 'operator'}

        def aws(*args, region):
            if args[:2] == ('sts', 'get-caller-identity'):
                account = config['aws']['account_id']
                role = ke.identifiers(env, config)['role_name']
                return {'Account': account, 'Arn': 'arn:aws:sts::%s:assumed-role/%s/session' % (account, role)}
            raise RuntimeError('not required for this check')

        result = report(env, actions=actions, aws=aws, authorization_id=auth['id'],
                        lifecycle_scope='deploy-and-verify', run_id='12345',
                        authorization_reader=lambda identity: auth, now=now)
        self.assertEqual(result['checks']['authorization']['status'], 'passed')
        result = report(env, actions=actions, aws=aws, authorization_id=auth['id'],
                        lifecycle_scope='rehearsal-and-teardown', run_id='12345',
                        authorization_reader=lambda identity: auth, now=now)
        self.assertEqual(result['checks']['authorization']['status'], 'failed')

    def test_fresh_chain_state_requires_empty_guard_state_and_ownership(self):
        config = ke.load()
        env = next(iter(config['environments']))
        registered = ke.environment(env, config)
        now = dt.datetime(2026, 11, 16, 12, 0, tzinfo=dt.timezone.utc)
        auth = chain_authorization_dispatch.build_authorization(
            environment=env, lifecycle_scope='deploy-and-verify', actor='operator',
            repository=config['github']['repository'], ref='refs/heads/main', commit='a' * 40,
            run_id='12345', config_bytes=(KIT / 'sandbox-kit.config.json').read_bytes(),
            lock_digests=chain_authorization_dispatch._lock_digests(KIT),
            profile=registered['profile'],
            capabilities=chain_authorization_dispatch._capabilities(env, config), public_applications=registered['public_applications'], now=now)
        actions = {'repository': config['github']['repository'], 'ref': 'refs/heads/main',
                   'sha': 'a' * 40, 'actor': 'operator', 'triggering_actor': 'operator'}
        account = config['aws']['account_id']
        role = ke.identifiers(env, config)['role_name']

        def make(listing=None, history=None, states=None, state_doc=None, ownership=None):
            state_doc = state_doc if state_doc is not None else {'resources': []}
            def aws(*args, region):
                if args[:2] == ('sts', 'get-caller-identity'):
                    return {'Account': account, 'Arn': 'arn:aws:sts::%s:assumed-role/%s/s' % (account, role)}
                if args[:2] == ('s3api', 'list-objects-v2'):
                    prefix = args[args.index('--prefix') + 1]
                    if prefix.endswith('/terraform.tfstate'):
                        return states or {'IsTruncated': False}
                    return listing or {'KeyCount': 0}
                if args[:2] == ('s3api', 'get-object'):
                    Path(args[-1]).write_text(json.dumps(ownership if 'chain-ownership.json' in args[args.index('--key') + 1] else state_doc))
                    return {}
                if args[:2] == ('s3api', 'list-object-versions'):
                    return {'IsTruncated': False} if history is None else history
                raise RuntimeError('not required for this check')
            return aws

        def run(aws):
            return report(env, actions=actions, aws=aws, authorization_id=auth['id'],
                          lifecycle_scope='deploy-and-verify', run_id='12345',
                          authorization_reader=lambda identity: auth, now=now)['checks']['chain_and_environment_state']['status']
        def state_status(aws):
            return report(env, actions=actions, aws=aws, authorization_id=auth['id'],
                          lifecycle_scope='deploy-and-verify', run_id='12345',
                          authorization_reader=lambda identity: auth, now=now)['checks']['environment_state_empty']
        self.assertEqual(run(make()), 'passed')
        self.assertEqual(run(make(listing={'Contents': [{'Key': 'x'}], 'KeyCount': 1})), 'blocked')
        self.assertEqual(run(make(history={'IsTruncated': False, 'Versions': [{'Key': 'k'}]})), 'blocked')
        self.assertEqual(run(make(history={'IsTruncated': False, 'DeleteMarkers': [{'Key': 'k'}]})), 'blocked')
        self.assertEqual(run(make(history={})), 'blocked')
        ownership_key = 'environments/%s/chain-ownership.json' % env
        live = {'IsTruncated': False, 'Versions': [{'Key': ownership_key, 'IsLatest': True}]}
        self.assertEqual(run(make(history=live, ownership={'status': 'released'})), 'passed')
        self.assertEqual(run(make(history=live, ownership={'chain_id': 'c'})), 'blocked')
        history = {'IsTruncated': False, 'Versions': [{'Key': ownership_key, 'IsLatest': True}, {'Key': ownership_key, 'IsLatest': False}]}
        self.assertEqual(run(make(history=history, ownership={'status': 'released'})), 'passed')
        self.assertEqual(run(make(history=history, ownership={'chain_id': 'c'})), 'blocked')
        two_latest = {'IsTruncated': False, 'Versions': [{'Key': ownership_key, 'IsLatest': True}, {'Key': ownership_key, 'IsLatest': True}]}
        self.assertEqual(run(make(history=two_latest, ownership={'status': 'released'})), 'blocked')
        other_key = {'IsTruncated': False, 'Versions': [{'Key': ownership_key + '.bak', 'IsLatest': True}]}
        self.assertEqual(run(make(history=other_key, ownership={'status': 'released'})), 'blocked')
        tf = {'IsTruncated': False, 'Contents': [{'Key': 'environments/e/main/terraform.tfstate'}]}
        self.assertEqual(run(make(states=tf)), 'passed')
        self.assertEqual(run(make(states=tf, state_doc={'resources': [{'type': 'aws_instance', 'mode': 'managed', 'instances': [{}]}]})), 'blocked')
        empty_rows = make(states=tf, state_doc={'resources': [{'type': 'terraform_data', 'mode': 'managed', 'instances': []}]})
        self.assertEqual(state_status(empty_rows)['status'], 'passed', state_status(empty_rows))
        self.assertEqual(run(make(states=tf, state_doc={'resources': [{'type': 'terraform_data', 'mode': 'managed'}]})), 'blocked')
        self.assertEqual(run(make(states={'IsTruncated': False, 'Contents': [{'Key': 'environments/e/a.tflock'}]})), 'blocked')
        self.assertEqual(run(make(states=tf, state_doc={'resources': [{'mode': 'data', 'type': 'x'}]})), 'passed')
        self.assertEqual(run(make(states={'IsTruncated': True, 'Contents': []})), 'blocked')
        self.assertEqual(run(make(states={'NextToken': 't', 'Contents': []})), 'blocked')
        self.assertEqual(run(make(states={'KeyCount': 0})), 'passed')

    def test_failed_aws_read_reports_only_a_bare_error_code(self):
        from orchestrator_preflight import AwsReadFailed, aws_read
        import subprocess
        from unittest.mock import patch
        err = subprocess.CompletedProcess([], 255, b'', b'An error occurred (AccessDenied) when calling X: arn:secret')
        with patch('orchestrator_preflight.subprocess.run', return_value=err):
            with self.assertRaises(AwsReadFailed) as caught:
                aws_read('s3api', 'list-objects-v2', region='r')
        self.assertEqual(caught.exception.code, 'AccessDenied')
        self.assertNotIn('secret', str(caught.exception))

    def test_caches_pass_only_when_the_artifact_cache_is_complete(self):
        from unittest.mock import patch
        config = ke.load()
        env = next(iter(config['environments']))
        actions = {'repository': config['github']['repository'], 'ref': 'refs/heads/main'}
        account, role = config['aws']['account_id'], ke.identifiers(env, config)['role_name']
        aws = lambda *a, region: {'Account': account, 'Arn': 'arn:aws:sts::%s:assumed-role/%s/s' % (account, role)} \
            if a[:2] == ('sts', 'get-caller-identity') else {}
        for outcome, status in (({'present': 1, 'missing': 0, 'uncovered': [], 'unaccounted': []}, 'blocked'),):
            with patch('artifact_cache.inspect', return_value=outcome), patch('chain_store_aws_cli.ChainStoreAwsCli'):
                result = report(env, actions=actions, aws=aws)
            # external_store is not reachable with this stub, so the dependency blocks the check.
            self.assertEqual(result['checks']['caches']['status'], status)

    def test_cli_verifier_adapter_maps_read_calls_and_expected_owner(self):
        calls = []
        def fake(*args):
            calls.append(args)
            return {'Status': 'Enabled'}
        result = AwsCliClient('s3api', fake).get_bucket_versioning(
            Bucket='store-bucket', ExpectedBucketOwner='123456789012')
        self.assertEqual(result, {'Status': 'Enabled'})
        self.assertEqual(calls, [('s3api', 'get-bucket-versioning', '--bucket', 'store-bucket',
                                  '--expected-bucket-owner', '123456789012')])

    def test_wireguard_syntax_rejects_unsafe_hooks_and_malformed_values(self):
        wireguard_config(WG)
        for bad in ('', WG + 'PostUp = secret-command\n', WG.replace(KEY, 'bad-key', 1),
                    WG.replace('10.0.0.2/32', 'invalid'), WG.replace(':51820', ':99999'),
                    WG.replace('[Peer]', '[Peer]\nPublicKey = ' + KEY),
                    '[DEFAULT]\nPrivateKey = x\n' + WG):
            with self.subTest(case=bad[:20]), self.assertRaises(CheckFailure):
                wireguard_config(bad)

    def test_repository_inputs_run_without_aws_and_report_multiple_failures(self):
        path, config = variant(REFERENCE, esignet={'captcha': True})
        env = REFERENCE
        actions = {'repository': config['github']['repository'], 'ref': 'wrong'}
        secrets = {'KIT_WIREGUARD_CONFIG': 'secret-invalid', 'ESIGNET_CAPTCHA_SITE_KEY': 'secret-site'}
        result = report(env, config_path=path, actions=actions, secrets=secrets)
        for name in ('KIT_WIREGUARD_CONFIG', 'ESIGNET_CAPTCHA_SECRET_KEY', 'captcha_pair', 'github_context'):
            self.assertEqual(result['checks'][name]['status'], 'failed')
        self.assertEqual(result['checks']['ESIGNET_CAPTCHA_SITE_KEY']['status'], 'passed')
        self.assertEqual(result['checks']['identity']['blocked_by'], 'github_context')
        self.assertEqual(result['checks']['external_store']['blocked_by'], 'identity')
        self.assertEqual(result['checks']['tls_material']['blocked_by'], 'identity')
        self.assertNotIn('secret-invalid', json.dumps(result))
        self.assertNotIn('secret-site', json.dumps(result))

    def test_captcha_required_and_optional_pair(self):
        path, config = variant(REFERENCE, esignet={'captcha': True})
        actions = {'repository': config['github']['repository'], 'ref': 'refs/heads/' + config['github'].get('branch', 'main')}
        values = {'KIT_WIREGUARD_CONFIG': WG, 'ESIGNET_CAPTCHA_SITE_KEY': 'site-key', 'ESIGNET_CAPTCHA_SECRET_KEY': 'secret-key'}
        result = report(REFERENCE, config_path=path, actions=actions, secrets=values, aws=unavailable_aws)
        for name in ('KIT_WIREGUARD_CONFIG', 'ESIGNET_CAPTCHA_SITE_KEY', 'ESIGNET_CAPTCHA_SECRET_KEY', 'captcha_pair'):
            self.assertEqual(result['checks'][name]['status'], 'passed')
        self.assertFalse(result['passed'])
        result = report(REFERENCE, actions=actions, secrets={'KIT_WIREGUARD_CONFIG': WG}, aws=unavailable_aws)    # the shipped file: eSignet CAPTCHA off
        self.assertEqual(result['checks']['captcha_pair']['status'], 'passed')
        self.assertEqual(result['checks']['ESIGNET_CAPTCHA_SECRET_KEY']['status'], 'passed')
        result = report(REFERENCE, config_path=path, actions=actions, secrets={'KIT_WIREGUARD_CONFIG': WG}, aws=unavailable_aws)
        self.assertEqual(result['checks']['ESIGNET_CAPTCHA_SITE_KEY']['status'], 'failed')
        self.assertEqual(result['checks']['ESIGNET_CAPTCHA_SECRET_KEY']['status'], 'failed')

    def test_mosip_captcha_is_off_by_default_so_no_key_is_needed_and_none_is_read(self):
        config = json.loads((KIT / 'sandbox-kit.config.json').read_text())
        raw = config['environments'][REFERENCE]
        self.assertEqual((raw['mosip_captcha'], raw['optional_groups'], raw['esignet']), (False, {'esignet': False}, {'captcha': False}))
        actions = {'repository': config['github']['repository'], 'ref': 'refs/heads/' + config['github'].get('branch', 'main')}
        names = ('MOSIP_CAPTCHA_SITE_KEY', 'MOSIP_CAPTCHA_SECRET_KEY', 'ESIGNET_CAPTCHA_SITE_KEY', 'ESIGNET_CAPTCHA_SECRET_KEY', 'captcha_pair')
        result = report(REFERENCE, actions=actions, secrets={'KIT_WIREGUARD_CONFIG': WG}, aws=unavailable_aws)
        self.assertEqual([result['checks'][n]['status'] for n in names], ['passed'] * 5)
        self.assertNotIn('MOSIP_CAPTCHA', json.dumps(result.get('missing_inputs', [])))
        given = {'KIT_WIREGUARD_CONFIG': WG, 'MOSIP_CAPTCHA_SITE_KEY': 'site-value', 'MOSIP_CAPTCHA_SECRET_KEY': 'secret-value'}
        result = report(REFERENCE, actions=actions, secrets=given, aws=unavailable_aws)       # a supplied key is neither required nor echoed
        self.assertNotIn('secret-value', json.dumps(result))

    def test_mosip_captcha_on_is_refused_by_name_until_the_owner_pair_is_supplied(self):
        path, config = variant(REFERENCE, mosip_captcha=True)
        actions = {'repository': config['github']['repository'], 'ref': 'refs/heads/' + config['github'].get('branch', 'main')}
        names = ('MOSIP_CAPTCHA_SITE_KEY', 'MOSIP_CAPTCHA_SECRET_KEY')
        result = report(REFERENCE, config_path=path, actions=actions, secrets={'KIT_WIREGUARD_CONFIG': WG}, aws=unavailable_aws)
        self.assertEqual([result['checks'][n]['status'] for n in names], ['failed', 'failed'])
        self.assertEqual({m['name'] for m in result['missing_inputs']} & set(names), set(names))
        given = {'KIT_WIREGUARD_CONFIG': WG, 'MOSIP_CAPTCHA_SITE_KEY': 'site-value', 'MOSIP_CAPTCHA_SECRET_KEY': 'secret-value'}
        result = report(REFERENCE, config_path=path, actions=actions, secrets=given, aws=unavailable_aws)
        self.assertEqual([result['checks'][n]['status'] for n in names], ['passed', 'passed'])
        self.assertNotIn('secret-value', json.dumps(result))
        given['MOSIP_CAPTCHA_SECRET_KEY'] = ' padded '
        result = report(REFERENCE, config_path=path, actions=actions, secrets=given, aws=unavailable_aws)
        self.assertEqual(result['checks']['MOSIP_CAPTCHA_SECRET_KEY']['status'], 'failed')
        self.assertEqual(result['checks']['MOSIP_CAPTCHA_SITE_KEY']['status'], 'passed')

    def test_mosip_captcha_on_is_refused_for_a_selection_profile_and_a_non_boolean_anywhere(self):
        config = json.loads((KIT / 'sandbox-kit.config.json').read_text())
        config['environments']['hackathon-small']['mosip_captcha'] = True
        self.assertTrue(any('reference profile only' in p for p in ke.check(config)))
        config['environments']['hackathon-small']['mosip_captcha'] = 'yes'
        self.assertTrue(any('mosip_captcha is a boolean' in p for p in ke.check(config)))
        config = json.loads((KIT / 'sandbox-kit.config.json').read_text())
        config['environments'][REFERENCE]['optional_groups'] = {'esignet': True}
        self.assertTrue(any('optional_groups' in p for p in ke.check(config)))            # the reference chain never runs eSignet

    def test_esignet_opt_in_requires_captcha_pair_for_hackathon(self):
        config = json.loads((KIT / 'sandbox-kit.config.json').read_text())
        config['environments']['hackathon-small']['optional_groups']['esignet'] = True
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'config.json'
            path.write_text(json.dumps(config))
            result = report('hackathon-small', config_path=path,
                            actions={'repository': config['github']['repository'], 'ref': 'refs/heads/main'},
                            secrets={'KIT_WIREGUARD_CONFIG': WG}, aws=unavailable_aws)
        self.assertEqual(result['checks']['ESIGNET_CAPTCHA_SITE_KEY']['status'], 'failed')
        self.assertEqual(result['checks']['ESIGNET_CAPTCHA_SECRET_KEY']['status'], 'failed')

    def test_independent_failures_report_together_and_block_dependents(self):
        def fail():
            raise ValueError('secret-value')
        result = run_checks([('config', (), fail), ('identity', (), fail),
                             ('storage', ('identity',), lambda: self.fail('blocked check ran')),
                             ('authorization', (), None)])
        self.assertFalse(result['passed'])
        self.assertEqual(result['checks']['storage'], {'status': 'blocked', 'blocked_by': 'identity', 'source': 'unclassified'})
        self.assertEqual(result['checks']['authorization']['reason'], 'not_implemented')
        self.assertEqual(result['checks']['config']['status'], 'failed')
        self.assertNotIn('secret-value', json.dumps(result))

    def test_public_entry_permissions_are_read_before_deployment(self):
        """The entry's own reads must be allowed for the environment that selects public access; an entry that does not exist yet is fine."""
        config = json.loads((KIT / 'sandbox-kit.config.json').read_text())
        for row in config['environments'].values():
            row['public_access'] = {'applications': []}
        env = next(name for name, row in config['environments'].items() if row['profile'] == 'hackathon')
        config['environments'][env]['public_access'] = {'applications': ['register-id', 'iam']}
        path = Path(tempfile.mkdtemp(prefix='preflight-config-')) / 'config.json'
        path.write_text(json.dumps(config))
        actions = {'repository': config['github']['repository'], 'ref': 'refs/heads/' + config['github'].get('branch', 'main')}
        account = config['aws']['account_id']
        calls = []
        def allowed(*args, region):
            calls.append(args[:2])
            if args[:2] == ('sts', 'get-caller-identity'):
                return {'Account': account, 'Arn': 'arn:aws:sts::%s:assumed-role/sandboxkit-actions-env-%s/session' % (account, env)}
            if args[:2] == ('elbv2', 'describe-load-balancers'):
                raise preflight.AwsReadFailed('LoadBalancerNotFound')
            if args[:2] == ('elbv2', 'describe-target-groups'):
                raise preflight.AwsReadFailed('TargetGroupNotFound')
            raise RuntimeError('not needed here')
        result = report(env, config_path=path, actions=actions, aws=allowed)
        self.assertEqual(result['checks']['public_entry_permissions']['status'], 'passed')
        self.assertIn(('elbv2', 'describe-load-balancers'), calls)
        self.assertIn(('elbv2', 'describe-target-groups'), calls)
        for operation in ('describe-load-balancers', 'describe-target-groups'):
            def denied(*args, region):
                if args[:2] == ('elbv2', operation):
                    raise preflight.AwsReadFailed('AccessDenied')
                return allowed(*args, region=region)
            blocked = report(env, config_path=path, actions=actions, aws=denied)
            self.assertEqual(blocked['checks']['public_entry_permissions']['status'], 'failed', operation)
            self.assertEqual(blocked['checks']['public_entry_permissions']['code'], 'PublicEntryPermissionsMissing')
        def throttled(*args, region):
            if args[0] == 'elbv2':
                raise preflight.AwsReadFailed('Throttling')
            return allowed(*args, region=region)
        self.assertEqual(report(env, config_path=path, actions=actions, aws=throttled)['checks']['public_entry_permissions']['code'], 'Throttling')
        other = next(name for name in config['environments'] if name != env)
        calls.clear()
        def other_identity(*args, region):
            data = allowed(*args, region=region)
            return {**data, 'Arn': data['Arn'].replace(env, other)} if args[:2] == ('sts', 'get-caller-identity') else data
        unselected = report(other, config_path=path, actions=actions, aws=other_identity)
        self.assertEqual(unselected['checks']['public_entry_permissions']['status'], 'passed')
        self.assertNotIn(('elbv2', 'describe-load-balancers'), calls)

    def test_graph_and_empty_report_fail_closed(self):
        self.assertFalse(run_checks([])['passed'])
        with self.assertRaises(ValueError):
            run_checks([('storage', ('identity',), lambda: None)])
        with self.assertRaises(ValueError):
            run_checks([('same', (), lambda: None), ('same', (), lambda: None)])

    def test_valid_config_and_context_do_not_pass_incomplete_checks(self):
        config = json.loads((KIT / 'sandbox-kit.config.json').read_text())
        environment = next(iter(config['environments']))
        actions = {'repository': config['github']['repository'],
                   'ref': 'refs/heads/' + config['github'].get('branch', 'main')}
        result = report(environment, actions=actions, aws=unavailable_aws)
        self.assertEqual(result['checks']['config']['status'], 'passed')
        self.assertEqual(result['checks']['github_context']['status'], 'passed')
        self.assertEqual(result['checks']['identity']['reason'], 'check_failed')
        self.assertEqual(result['checks']['capacity_quota']['blocked_by'], 'identity')
        self.assertFalse(result['passed'])

    def test_read_only_aws_checks_and_mismatch(self):
        config = ke.load()
        env = next(iter(config['environments']))
        account = config['aws']['account_id']
        base = config['shared_base']['id']
        zones = config['network']['availability_zones']
        actions = {'repository': config['github']['repository'], 'ref': 'refs/heads/' + config['github'].get('branch', 'main')}
        kms_arn = 'arn:aws:kms:%s:%s:key/12345678-abcd' % (config['aws']['region'], account)
        import review_chain_store_plan
        store_bucket = ke.chain_store_bucket_name(env, config)
        store_role = ke.identifiers(env, config)['role_name']
        bucket_policy, role_policy = review_chain_store_plan.expected_policies(
            store_bucket, store_role, account, env, config['aws']['state_bucket'], base, kms_arn)
        vpc = 'vpc-12345678'
        subnets = {str(i): 'subnet-%08x' % (i + 1) for i in range(len(zones))}
        state = {'outputs': {'contract': {'type': 'object', 'value': {
            'shared_base_id': base, 'state_key': 'shared/%s/base/terraform.tfstate' % base,
            'resource_handoff': {'shared_base_id': base, 'vpc_id': vpc, 'private_subnet_ids': subnets}}}}}
        calls = []
        def aws(*args, region):
            calls.append(args[:2])
            if args[:2] == ('sts', 'get-caller-identity'):
                return {'Account': account, 'Arn': 'arn:aws:sts::%s:assumed-role/sandboxkit-actions-env-%s/session' % (account, env)}
            if args[:2] == ('s3api', 'get-bucket-versioning'):
                return {'Status': 'Enabled'}
            if args[:2] == ('s3api', 'get-bucket-encryption'):
                bucket_arg = args[args.index('--bucket') + 1]
                if bucket_arg == store_bucket:
                    return {'ServerSideEncryptionConfiguration': {'Rules': [{'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': 'aws:kms', 'KMSMasterKeyID': kms_arn}}]}}
                return {'ServerSideEncryptionConfiguration': {'Rules': [{'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': 'AES256'}}]}}
            if args[:2] == ('s3api', 'get-bucket-acl'):
                return {}
            if args[:2] == ('s3api', 'get-bucket-location'):
                return {'LocationConstraint': config['aws']['region']}
            if args[:2] == ('s3api', 'get-public-access-block'):
                return {'PublicAccessBlockConfiguration': {name: True for name in
                    ('BlockPublicAcls', 'BlockPublicPolicy', 'IgnorePublicAcls', 'RestrictPublicBuckets')}}
            if args[:2] == ('s3api', 'get-bucket-policy'):
                return {'Policy': json.dumps(bucket_policy)}
            if args[:2] == ('iam', 'list-role-policies'):
                return {'PolicyNames': ['store-policy']}
            if args[:2] == ('iam', 'get-role-policy'):
                return {'PolicyDocument': role_policy}
            if args[:2] == ('kms', 'describe-key'):
                return {'KeyMetadata': {'Arn': kms_arn, 'Enabled': True, 'KeyState': 'Enabled',
                    'KeyUsage': 'ENCRYPT_DECRYPT', 'CustomerMasterKeySpec': 'SYMMETRIC_DEFAULT',
                    'MultiRegion': False, 'Origin': 'AWS_KMS', 'Description': 'Protected chain store for ' + env}}
            if args[:2] == ('kms', 'get-key-rotation-status'):
                return {'KeyRotationEnabled': True}
            if args[:2] == ('kms', 'get-key-policy'):
                return {'Policy': json.dumps({'Version': '2012-10-17', 'Statement': [{
                    'Sid': 'EnableAccountAdministration', 'Effect': 'Allow',
                    'Principal': {'AWS': 'arn:aws:iam::' + account + ':root'},
                    'Action': 'kms:*', 'Resource': '*'}]})}
            if args[:2] == ('s3api', 'get-object'):
                Path(args[-1]).write_text(json.dumps(state))
                return {}
            if args[:2] == ('ec2', 'describe-vpcs'):
                return {'Vpcs': [{'VpcId': vpc, 'State': 'available'}]}
            if args[:2] == ('ec2', 'describe-subnets'):
                index = list(subnets.values()).index(args[-1])
                return {'Subnets': [{'SubnetId': args[-1], 'VpcId': vpc, 'State': 'available', 'AvailabilityZone': zones[index]}]}
            if args[:2] == ('ec2', 'describe-instances') and any('KitRole' in arg for arg in args):
                return {'Reservations': [{'Instances': [{'PrivateIpAddress': config['access']['private_probe_ip'],
                    'VpcId': vpc, 'State': {'Name': 'running'}, 'Tags': [{'Key': 'KitSharedBase', 'Value': base},
                    {'Key': 'KitRole', 'Value': 'wireguard'}]}]}]}
            if args[:2] == ('route53', 'get-hosted-zone'):
                return {'HostedZone': {'Id': '/hostedzone/' + config['dns']['hosted_zone_id']}}
            if args[:2] == ('elbv2', 'describe-load-balancers'):
                raise preflight.AwsReadFailed('LoadBalancerNotFound')
            if args[:2] == ('elbv2', 'describe-target-groups'):
                raise preflight.AwsReadFailed('TargetGroupNotFound')
            raise AssertionError('unexpected call')
        from unittest.mock import patch
        with patch('artifact_cache.inspect', return_value={'present': 3, 'missing': 0, 'uncovered': ['os_packages'], 'unaccounted': []}), \
                patch('chain_store_aws_cli.ChainStoreAwsCli'):
            result = report(env, actions=actions, aws=aws)
        for name in ('identity', 'bucket_versioning', 'bucket_encryption', 'shared_base', 'hosted_zone'):
            self.assertEqual(result['checks'][name]['status'], 'passed', name)
        self.assertEqual(result['checks']['gateway_private_source']['status'], 'passed')
        def wrong_gateway(*args, region):
            if args[:2] == ('ec2', 'describe-instances') and any('KitRole' in arg for arg in args):
                data = aws(*args, region=region)
                data['Reservations'][0]['Instances'][0]['PrivateIpAddress'] = '10.1.2.3'
                return data
            return aws(*args, region=region)
        mismatch = report(env, actions=actions, aws=wrong_gateway)
        self.assertEqual(mismatch['checks']['gateway_private_source']['code'], 'GatewayPrivateIpMismatch')
        self.assertNotIn('10.1.2.3', json.dumps(mismatch))
        def wrong_vpc(*args, region):
            if args[:2] == ('ec2', 'describe-instances') and any('KitRole' in arg for arg in args):
                data = aws(*args, region=region)
                data['Reservations'][0]['Instances'][0]['VpcId'] = 'vpc-abcdef12'
                return data
            return aws(*args, region=region)
        mismatch = report(env, actions=actions, aws=wrong_vpc)
        self.assertEqual(mismatch['checks']['gateway_private_source']['code'], 'GatewayIdentityMismatch')
        for mutation in ('missing', 'duplicate', 'wrong_tag', 'stopped'):
            def invalid_host(*args, region):
                data = aws(*args, region=region)
                if args[:2] == ('ec2', 'describe-instances') and any('KitRole' in arg for arg in args):
                    hosts = data['Reservations'][0]['Instances']
                    if mutation == 'missing': hosts.clear()
                    elif mutation == 'duplicate': hosts.append(dict(hosts[0]))
                    elif mutation == 'wrong_tag': hosts[0]['Tags'][0]['Value'] = 'other'
                    else: hosts[0]['State']['Name'] = 'stopped'
                return data
            bad_host = report(env, actions=actions, aws=invalid_host)
            self.assertEqual(bad_host['checks']['gateway_private_source']['code'], 'GatewayIdentityMismatch', mutation)
        self.assertEqual(result['checks']['external_store']['status'], 'passed')
        self.assertEqual(result['checks']['shared_base_and_storage']['status'], 'passed')
        self.assertEqual(result['checks']['chain_and_environment_state']['status'], 'blocked')
        self.assertEqual(result['checks']['caches']['status'], 'failed')
        self.assertEqual(result['checks']['caches']['code'], 'UncoveredOsPackages')
        self.assertFalse(result['passed'])
        self.assertTrue(all(op in {'get-caller-identity', 'get-bucket-versioning', 'get-bucket-encryption', 'get-bucket-acl', 'get-bucket-location', 'get-public-access-block', 'get-bucket-policy', 'get-role-policy', 'list-role-policies', 'describe-key', 'get-key-rotation-status', 'get-key-policy', 'get-object', 'describe-vpcs', 'describe-subnets', 'get-hosted-zone', 'describe-instance-type-offerings', 'get-service-quota', 'describe-instances', 'describe-capacity-reservations', 'list-objects-v2', 'list-object-versions', 'describe-load-balancers', 'describe-target-groups'} for _, op in calls))
        def wrong_role(*args, region):
            return {'Account': account, 'Arn': 'arn:aws:sts::%s:assumed-role/wrong/session' % account}
        result = report(env, actions=actions, aws=wrong_role)
        self.assertEqual(result['checks']['identity']['status'], 'failed')
        self.assertEqual(result['checks']['bucket_versioning']['blocked_by'], 'identity')
        def broken_bucket(*args, region):
            if args[:2] == ('s3api', 'get-bucket-versioning'):
                return {'Status': 'Suspended'}
            if args[:2] == ('s3api', 'get-bucket-encryption'):
                raise ValueError('sensitive error')
            return aws(*args, region=region)
        result = report(env, actions=actions, aws=broken_bucket)
        self.assertEqual(result['checks']['bucket_versioning']['status'], 'failed')
        self.assertEqual(result['checks']['bucket_encryption']['status'], 'failed')
        self.assertEqual(result['checks']['shared_base']['status'], 'passed')
        self.assertNotIn('sensitive error', json.dumps(result))
        for value in (True, None, 'false'):
            state['outputs']['contract']['sensitive'] = value
            result = report(env, actions=actions, aws=aws)
            self.assertEqual(result['checks']['shared_base']['status'], 'failed')
        state['outputs']['contract']['sensitive'] = False
        result = report(env, actions=actions, aws=aws)
        self.assertEqual(result['checks']['shared_base']['status'], 'passed')
        state['outputs']['contract']['value']['resource_handoff']['shared_base_id'] = 'wrong'
        result = report(env, actions=actions, aws=aws)
        self.assertEqual(result['checks']['shared_base']['status'], 'failed')
        self.assertEqual(result['checks']['bucket_encryption']['status'], 'passed')

    def test_capacity_checks_profiles_and_report_independent_failures(self):
        import kit_machines
        config = json.loads((KIT / 'sandbox-kit.config.json').read_text())
        actions = {'repository': config['github']['repository'],
                   'ref': 'refs/heads/' + config['github'].get('branch', 'main')}
        zones = config['network']['availability_zones']
        for env, selected in config['environments'].items():
            kinds = {row['instance_type'] for row in kit_machines.environment_vms(selected['profile'], selected['size']).values()}
            def fake(*args, region):
                if args[:2] == ('sts', 'get-caller-identity'):
                    return {'Account': config['aws']['account_id'],
                            'Arn': 'arn:aws:sts::%s:assumed-role/sandboxkit-actions-env-%s/session' % (config['aws']['account_id'], env)}
                if args[:2] == ('ec2', 'describe-instance-type-offerings'):
                    return {'InstanceTypeOfferings': [{'Location': zones[0], 'InstanceType': kind} for kind in kinds]}
                if args[:2] == ('service-quotas', 'get-service-quota'):
                    return {'Quota': {'Value': 1000}}
                if args[:2] == ('ec2', 'describe-instances'):
                    return {'Reservations': []}
                if args[:2] == ('ec2', 'describe-capacity-reservations'):
                    return {'CapacityReservations': []}
                raise ValueError('private-error')
            result = report(env, actions=actions, aws=fake)
            self.assertEqual(result['checks']['capacity_offerings']['status'], 'passed', env)
            self.assertEqual(result['checks']['capacity_quota']['status'], 'passed', env)
            def bad(*args, region):
                if args[:2] == ('ec2', 'describe-instance-type-offerings'):
                    return {'InstanceTypeOfferings': []}
                if args[:2] == ('service-quotas', 'get-service-quota'):
                    return {'Quota': {'Value': 1}}
                return fake(*args, region=region)
            result = report(env, actions=actions, aws=bad)
            self.assertEqual(result['checks']['capacity_offerings']['status'], 'failed', env)
            self.assertEqual(result['checks']['capacity_quota']['status'], 'failed', env)
            self.assertNotIn('private-error', json.dumps(result))

    def test_actor_check_requires_repository_permission_and_authenticated_dispatch(self):
        config = json.loads((KIT / 'sandbox-kit.config.json').read_text())
        env = next(iter(config['environments']))
        actor_id = operator_stub.OPERATOR
        actions = {'repository': config['github']['repository'],
                   'ref': 'refs/heads/' + config['github'].get('branch', 'main'),
                   'event_name': 'workflow_dispatch', 'actor': 'operator',
                   'actor_id': str(actor_id), 'triggering_actor': 'operator'}
        event = {'sender': {'login': 'operator', 'id': actor_id},
                 'repository': {'full_name': actions['repository']}}
        repository = operator_stub.Repository(operator=actor_id)
        with operator_stub.granting(repository):
            result = report(env, actions=actions, event=event, aws=unavailable_aws)
            self.assertEqual(result['checks']['actor']['status'], 'passed')
            self.assertEqual(result['checks']['authorization']['blocked_by'], 'identity')
            event['sender']['id'] += 1
            result = report(env, actions=actions, event=event, aws=unavailable_aws)
            self.assertEqual(result['checks']['actor']['status'], 'failed')
            event['sender']['id'] = actor_id
            repository.grants['operator'] = ('read', 'read')
            result = report(env, actions=actions, event=event, aws=unavailable_aws)
            self.assertEqual(result['checks']['config']['status'], 'passed')
            self.assertEqual(result['checks']['actor']['status'], 'failed')

    def test_bad_config_and_context_are_not_exposed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'config.json'
            path.write_text('{secret-value')
            result = report('secret-environment', path, {'repository': 'secret-repository'})
        self.assertEqual(result['checks']['config']['status'], 'failed')
        self.assertEqual(result['checks']['github_context']['blocked_by'], 'config')
        self.assertEqual(result['checks']['authorization']['blocked_by'], 'config')
        self.assertNotIn('secret-', json.dumps(result))

    def test_wrong_ref_fails_and_cli_returns_nonzero(self):
        config = json.loads((KIT / 'sandbox-kit.config.json').read_text())
        environment = next(iter(config['environments']))
        result = report(environment, actions={'repository': config['github']['repository'], 'ref': 'wrong'})
        self.assertEqual(result['checks']['github_context']['status'], 'failed')
        self.assertEqual(result['checks']['identity']['blocked_by'], 'github_context')
        command = [sys.executable, str(KIT / 'scripts/operations/orchestrator_preflight.py'), '--environment', environment]
        completed = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(completed.returncode, 1)
        self.assertFalse(json.loads(completed.stdout)['passed'])


class SourceCategories(unittest.TestCase):
    def test_each_check_names_its_source_category(self):
        for name, source in (('config', 'repository config'), ('github_context', 'github context'), ('identity', 'aws read'), ('tls_material', 'protected store (tls pair)'),
                             ('caches', 'protected store (artifact and data caches)'), ('ESIGNET_CAPTCHA_SECRET_KEY', 'repository secret'),
                             ('MOSIP_CAPTCHA_SITE_KEY', 'repository secret'), ('chain_ownership_absent', 'protected store'), ('something_new', 'unclassified')):
            self.assertEqual(preflight.source_of(name), source, name)

    def test_a_failed_input_is_named_with_its_source_and_never_a_value(self):
        result = run_checks([('config', (), lambda: None), ('MOSIP_CAPTCHA_SECRET_KEY', ('config',), lambda: (_ for _ in ()).throw(RuntimeError('value=Hunter2Hunter2'))),
                             ('tls_material', ('config',), lambda: (_ for _ in ()).throw(RuntimeError('boom')))])
        self.assertEqual(result['missing_inputs'], [{'name': 'MOSIP_CAPTCHA_SECRET_KEY', 'source': 'repository secret'},
                                                   {'name': 'tls_material', 'source': 'protected store (tls pair)'}])
        self.assertNotIn('Hunter2', json.dumps(result))
        self.assertEqual(result['by_source']['repository secret'], {'passed': 0, 'failed': 1, 'blocked': 0})
        self.assertEqual(result['by_source']['repository config'], {'passed': 1, 'failed': 0, 'blocked': 0})

    def test_blocked_checks_are_counted_but_are_not_reported_as_missing_inputs(self):
        result = run_checks([('identity', (), lambda: (_ for _ in ()).throw(RuntimeError('x'))), ('tls_material', ('identity',), lambda: None)])
        self.assertEqual(result['missing_inputs'], [])
        self.assertEqual(result['by_source']['protected store (tls pair)'], {'passed': 0, 'failed': 0, 'blocked': 1})


if __name__ == '__main__':
    unittest.main()
