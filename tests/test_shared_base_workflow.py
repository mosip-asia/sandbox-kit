"""The shared-base approval binds a reviewable material plan, the commit and the state in use, and the apply never deletes."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(KIT / 'scripts/operations'), str(KIT / 'scripts/implementation')]
import generate_private_inputs as gpi
import kit_environments as ke
import shared_base_workflow as sbw

COMMIT = 'a' * 40
INPUTS = 'b' * 64
IDENT = {'commit': COMMIT, 'inputs_sha256': INPUTS, 's3': {'version_id': 'v1', 'etag': '"e1"'}, 'terraform': {'serial': 7, 'lineage': 'L'}}


def ident(**changes):
    value = json.loads(json.dumps(IDENT))
    value.update(changes)
    return value


def change(address, actions, before=None, after=None, unknown=None, before_sensitive=None, after_sensitive=None):
    return {'address': address, 'change': {'actions': actions, 'before': before, 'after': after, 'after_unknown': unknown or {},
                                            'before_sensitive': before_sensitive or {}, 'after_sensitive': after_sensitive or {}}}


def plan(*rows):
    return {'resource_changes': list(rows)}


def sg(cidr='10.0.0.0/16', port=22):
    return plan(change('aws_security_group.access', ['update'], before={'ingress': [{'cidr_blocks': ['10.0.0.0/16'], 'from_port': 22}]},
                       after={'ingress': [{'cidr_blocks': [cidr], 'from_port': port}]}))


def result(returncode=0, stdout='', stderr=''):
    return mock.Mock(returncode=returncode, stdout=stdout, stderr=stderr)


class Review(unittest.TestCase):
    def test_the_review_shows_the_real_before_and_after_of_a_cidr_and_is_what_the_digest_hashes(self):
        review = sbw.build_review(sg(cidr='0.0.0.0/0'), IDENT)
        rows = review['document']['changes'][0]['changed']
        self.assertIn({'path': 'ingress.0.cidr_blocks.0', 'before': '10.0.0.0/16', 'after': '0.0.0.0/0'}, rows)
        self.assertEqual(review['sha256'], hashlib.sha256(review['raw']).hexdigest())          # the digest IS the hash of the document read
        text = '\n'.join(sbw.readable(review, values=True))
        self.assertIn('10.0.0.0/16', text)
        self.assertIn('0.0.0.0/0', text)

    def test_an_iam_policy_change_is_visible_with_its_values(self):
        def iam(policy):
            return plan(change('aws_iam_role_policy.x', ['update'], before={'policy': '{"Action":"ssm:SendCommand"}'}, after={'policy': policy}))
        review = sbw.build_review(iam('{"Action":"ssm:*"}'), IDENT)
        self.assertEqual(review['document']['changes'][0]['changed'], [{'path': 'policy', 'before': '{"Action":"ssm:SendCommand"}', 'after': '{"Action":"ssm:*"}'}])
        self.assertNotEqual(review['sha256'], sbw.build_review(iam('{"Action":"ssm:SendCommand"}'), IDENT)['sha256'])

    def test_the_log_output_names_paths_only_and_never_a_value(self):
        review = sbw.build_review(sg(cidr='203.0.113.77/32'), IDENT)
        public = '\n'.join(sbw.readable(review))
        self.assertIn('ingress.0.cidr_blocks.0 changes', public)
        self.assertNotIn('203.0.113.77', public)
        self.assertNotIn('10.0.0.0/16', public)

    def test_sensitive_values_are_not_written_down_yet_a_change_to_one_changes_the_digest(self):
        def secret(value):
            return plan(change('aws_x.y', ['update'], before={'token': 'old', 'name': 'n'}, after={'token': value, 'name': 'n'},
                               before_sensitive={'token': True}, after_sensitive={'token': True}))
        one, two = sbw.build_review(secret('hunter2'), IDENT), sbw.build_review(secret('correct-horse'), IDENT)
        self.assertNotIn(b'hunter2', one['raw'])
        self.assertNotIn(b'correct-horse', two['raw'])
        self.assertNotEqual(one['sha256'], two['sha256'])
        self.assertIn('sensitive_sha256', one['raw'].decode())

    def test_values_unknown_until_apply_are_marked_and_distinct_from_known_ones(self):
        known = plan(change('aws_instance.w', ['create'], after={'user_data': 'x'}))
        unknown = plan(change('aws_instance.w', ['create'], after={}, unknown={'user_data': True}))
        self.assertIn({'path': 'user_data', 'before': None, 'after': '(known after apply)'}, sbw.build_review(unknown, IDENT)['document']['changes'][0]['changed'])
        self.assertNotEqual(sbw.build_review(known, IDENT)['sha256'], sbw.build_review(unknown, IDENT)['sha256'])

    def test_delete_and_replace_are_refused(self):
        for actions in (['delete'], ['delete', 'create'], ['create', 'delete']):
            with self.subTest(actions), self.assertRaises(sbw.Refused):
                sbw.build_review(plan(change('aws_instance.wireguard', actions, before={'a': 1}, after={'a': 2})), IDENT)


class Approval(unittest.TestCase):
    def test_the_same_address_and_action_with_a_different_value_the_commit_or_the_state_is_refused(self):
        reviewed = sbw.build_review(sg(), IDENT)['sha256']
        sbw.gate_apply(sg(), reviewed, IDENT)
        for name, p, i in (('cidr opened', sg(cidr='0.0.0.0/0'), IDENT), ('port', sg(port=3389), IDENT),
                           ('commit', sg(), ident(commit='c' * 40)), ('inputs', sg(), ident(inputs_sha256='d' * 64)),
                           ('s3 version', sg(), ident(s3={'version_id': 'v2', 'etag': '"e1"'})),
                           ('terraform serial', sg(), ident(terraform={'serial': 8, 'lineage': 'L'})),
                           ('lineage', sg(), ident(terraform={'serial': 7, 'lineage': 'OTHER'}))):
            with self.subTest(name), self.assertRaises(sbw.Refused) as caught:
                sbw.gate_apply(p, reviewed, i)
            self.assertEqual(str(caught.exception), 'not_the_approved_plan')
        for value in ('', None, '0' * 64):
            with self.assertRaises(sbw.Refused):
                sbw.gate_apply(sg(), value, IDENT)

    def test_malformed_or_inconsistent_identity_is_refused_not_defaulted(self):
        for bad in (ident(commit=''), ident(commit='abc'), ident(inputs_sha256=''), ident(s3={}), ident(s3={'version_id': 'null', 'etag': 'e'}),
                    ident(terraform={}), ident(s3={'absent': True}), ident(terraform={'empty': True}), {}):
            with self.subTest(bad), self.assertRaises(sbw.Refused):
                sbw.build_review(sg(), bad)
        sbw.build_review(sg(), ident(s3={'absent': True}, terraform={'empty': True}))


class StateIdentity(unittest.TestCase):
    def head(self, **kw):
        return lambda argv: result(**kw)

    def test_only_a_confirmed_not_found_is_an_absent_state(self):
        absent = self.head(returncode=254, stderr='An error occurred (404) when calling the HeadObject operation: Not Found')
        self.assertEqual(sbw.s3_identity(absent, 'b', 'k', '111'), {'absent': True})
        for name, kw in {'access denied': dict(returncode=254, stderr='An error occurred (403) when calling the HeadObject operation: Forbidden'),
                         'network': dict(returncode=255, stderr='Could not connect to the endpoint URL'),
                         'timeout': dict(returncode=255, stderr='Read timeout on endpoint URL'),
                         'throttled': dict(returncode=254, stderr='An error occurred (503) when calling the HeadObject operation: Slow Down'),
                         'empty error': dict(returncode=1, stderr=''),
                         'wrong bucket owner': dict(returncode=254, stderr='An error occurred (403) ... AccessDenied')}.items():
            with self.subTest(name), self.assertRaises(sbw.Refused) as caught:
                sbw.s3_identity(self.head(**kw), 'b', 'k', '111')
            self.assertEqual(str(caught.exception), 'state_unreadable')

    def test_a_present_state_needs_a_real_version_id_and_an_etag(self):
        good = self.head(stdout=json.dumps({'VersionId': 'abc', 'ETag': '"e"'}))
        self.assertEqual(sbw.s3_identity(good, 'b', 'k', '111'), {'version_id': 'abc', 'etag': '"e"'})
        for body in ({'ETag': '"e"'}, {'VersionId': 'null', 'ETag': '"e"'}, {'VersionId': 'abc'}):
            with self.subTest(body), self.assertRaises(sbw.Refused):
                sbw.s3_identity(self.head(stdout=json.dumps(body)), 'b', 'k', '111')
        with self.assertRaises(sbw.Refused):
            sbw.s3_identity(self.head(stdout='not json'), 'b', 'k', '111')

    def test_terraforms_own_serial_and_lineage_are_the_identity_and_an_unreadable_state_refuses(self):
        self.assertEqual(sbw.terraform_identity(self.head(stdout=json.dumps({'serial': 4, 'lineage': 'x'})), 'd'), {'serial': 4, 'lineage': 'x'})
        self.assertEqual(sbw.terraform_identity(self.head(stdout=''), 'd'), {'empty': True})
        for kw in (dict(returncode=1), dict(stdout='{'), dict(stdout=json.dumps({'serial': '4', 'lineage': 'x'})), dict(stdout=json.dumps({'serial': 4}))):
            with self.subTest(kw), self.assertRaises(sbw.Refused):
                sbw.terraform_identity(self.head(**kw), 'd')

    def test_the_two_views_must_agree(self):
        def run(argv):
            if argv[0] == 'aws':
                return result(returncode=254, stderr='(404) Not Found')
            return result(stdout=json.dumps({'serial': 1, 'lineage': 'x'}))
        with self.assertRaises(sbw.Refused) as caught:
            sbw.collect(run, bucket='b', key='k', account='1', chdir='d', commit=COMMIT, inputs_sha256=INPUTS)
        self.assertEqual(str(caught.exception), 'state_views_disagree')


class Cli(unittest.TestCase):
    def files(self, before, after, p=None):
        directory = tempfile.mkdtemp()
        paths = {}
        for name, value in (('before', before), ('after', after), ('plan', p or sg())):
            paths[name] = str(Path(directory, name + '.json'))
            Path(paths[name]).write_text(json.dumps(value))
        paths['review'] = str(Path(directory, 'review.json'))
        return paths

    def run_cli(self, mode, paths, *extra):
        with mock.patch('sys.stdout', new_callable=io.StringIO) as out:
            code = sbw.main([mode, '--plan-json', paths['plan'], '--identity-before', paths['before'], '--identity-after', paths['after'],
                             '--review-out', paths['review'], *extra])
        return code, out.getvalue()

    def test_a_state_written_during_planning_refuses(self):
        paths = self.files(IDENT, ident(s3={'version_id': 'v2', 'etag': '"e2"'}))
        code, out = self.run_cli('plan', paths)
        self.assertEqual(code, 1)
        self.assertIn('state_changed_during_planning', out)
        self.assertFalse(Path(paths['review']).exists())

    def test_plan_writes_exactly_the_review_whose_hash_it_prints_and_apply_needs_that_digest(self):
        paths = self.files(IDENT, IDENT)
        code, out = self.run_cli('plan', paths)
        digest = json.loads(out.splitlines()[0])['sha256']
        self.assertEqual((code, hashlib.sha256(Path(paths['review']).read_bytes()).hexdigest()), (0, digest))
        self.assertEqual(self.run_cli('apply', paths, '--approved-sha256', digest)[0], 0)
        code, out = self.run_cli('apply', paths, '--approved-sha256', '0' * 64)
        self.assertEqual((code, 'not_the_approved_plan' in out), (1, True))

    def stored_review(self, p):
        paths = self.files(IDENT, IDENT, p)
        self.run_cli('plan', paths)
        return paths['review']

    def show(self, review, digest):
        with mock.patch('sys.stdout', new_callable=io.StringIO) as out:
            code = sbw.main(['show', '--review', review, '--expect-sha256', digest])
        return code, out.getvalue()

    def test_show_verifies_the_digest_first_then_prints_the_whole_document(self):
        review = self.stored_review(sg(cidr='0.0.0.0/0'))
        digest = hashlib.sha256(Path(review).read_bytes()).hexdigest()
        code, out = self.show(review, digest)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.splitlines()[0]), {'sha256': digest, 'verified': True})
        self.assertIn('0.0.0.0/0', out)

    def test_a_long_iam_policy_is_shown_in_full_with_nothing_truncated(self):
        statements = [{'Sid': 'S%d' % i, 'Effect': 'Allow', 'Action': ['ssm:SendCommand', 'ssm:GetCommandInvocation'], 'Resource': 'arn:aws:ssm:ap-south-1:111122223333:document/Doc%d' % i}
                      for i in range(60)]
        old = json.dumps({'Statement': statements[:59]})
        new = json.dumps({'Statement': statements[:59] + [dict(statements[59], Action='ssm:*', Resource='*')]})
        self.assertGreater(len(new), 5000)
        review = self.stored_review(plan(change('aws_iam_role_policy.x', ['update'], before={'policy': old}, after={'policy': new})))
        digest = hashlib.sha256(Path(review).read_bytes()).hexdigest()
        code, out = self.show(review, digest)
        self.assertEqual(code, 0)
        for index in range(60):                                          # every statement of both sides, to the last one
            self.assertIn('"Sid": "S%d"' % index, out)
        self.assertIn('"Action": "ssm:*"', out)                          # the end of the value, where a 400-character cut would hide the change
        self.assertIn('"Resource": "*"', out)
        self.assertEqual(out.count('"Sid": "S0"'), 2)                    # before and after both whole
        self.assertNotIn('...', out)

    def test_show_refuses_without_printing_anything_when_the_file_does_not_hash_to_the_digest(self):
        review = self.stored_review(sg(cidr='0.0.0.0/0'))
        good = hashlib.sha256(Path(review).read_bytes()).hexdigest()
        tampered = Path(review).read_bytes().replace(b'0.0.0.0/0', b'10.9.9.9/32')
        Path(review).write_bytes(tampered)
        for digest in (good, '0' * 64, 'not-a-digest', ''):
            with self.subTest(digest):
                code, out = self.show(review, digest)
                self.assertEqual(code, 1)
                self.assertIn('review_does_not_match_the_digest', out)
                self.assertNotIn('10.9.9.9', out)

    def test_the_digest_argument_is_required_so_a_review_cannot_be_read_unverified(self):
        review = self.stored_review(sg())
        with self.assertRaises(SystemExit), mock.patch('sys.stderr', new_callable=io.StringIO):
            sbw.main(['show', '--review', review])


class GuardedApply(unittest.TestCase):
    def setup_identity(self):
        path = Path(tempfile.mkdtemp(), 'identity.json')
        path.write_text(json.dumps(IDENT))
        return str(path)

    def run_guarded(self, state_now):
        def fake_run(argv):
            if argv[0] == 'aws':
                return result(stdout=json.dumps({'VersionId': state_now['version_id'], 'ETag': state_now['etag']}))
            return result(stdout=json.dumps({'serial': state_now['serial'], 'lineage': 'L'}))
        applied = []
        with mock.patch.object(sbw, '_run', fake_run), mock.patch.object(sbw.subprocess, 'run', side_effect=lambda argv, **k: applied.append(argv) or result()), \
                mock.patch('sys.stdout', new_callable=io.StringIO) as out:
            code = sbw.main(['guarded-apply', '--bucket', 'b', '--key', 'k', '--account', '1', '--chdir', 'd', '--identity', self.setup_identity(),
                             '--planfile', 'p.tfplan'])
        return code, applied, out.getvalue()

    def test_the_apply_runs_only_when_the_state_is_still_the_one_planned_against(self):
        code, applied, _ = self.run_guarded({'version_id': 'v1', 'etag': '"e1"', 'serial': 7})
        self.assertEqual((code, applied), (0, [['terraform', '-chdir=d', 'apply', '-input=false', 'p.tfplan']]))

    def test_a_state_written_since_the_plan_stops_the_apply_before_terraform_runs(self):
        for now in ({'version_id': 'v2', 'etag': '"e1"', 'serial': 7}, {'version_id': 'v1', 'etag': '"e1"', 'serial': 8}):
            with self.subTest(now):
                code, applied, out = self.run_guarded(now)
                self.assertEqual((code, applied), (1, []))
                self.assertIn('state_changed_since_the_plan', out)


class Inputs(unittest.TestCase):
    def test_the_inputs_come_from_the_config_network_section_and_hold_no_secret(self):
        config = ke.load()
        document = gpi.shared_base(config)
        self.assertEqual(document['shared_base_id'], config['shared_base']['id'])
        self.assertEqual(document['access_configuration']['vpn_cidr'], config['network']['vpn_cidr'])
        self.assertNotRegex(json.dumps(document), r'PRIVATE KEY|aws_secret_access_key|AKIA[0-9A-Z]{16}')


@unittest.skipUnless((KIT / '.github/workflows/sandbox-kit-shared-base.yml').is_file(), 'workflow not shipped')
class Workflow(unittest.TestCase):
    path = KIT / '.github/workflows/sandbox-kit-shared-base.yml'
    text = path.read_text() if path.is_file() else ''

    def test_it_uses_the_oidc_role_the_s3_backend_and_the_shared_guard_and_no_secret(self):
        for needed in ('configure-aws-credentials', 'backend_config.py', '--layer shared-base', 'generate_private_inputs.py', 'shared-base',
                       'with_guard.py', '--scope shared', 'workflow_dispatch', 'id-token: write', 'approved_actions_sha256'):
            self.assertIn(needed, self.text)
        self.assertNotIn('secrets.', self.text.replace('secrets: inherit', ''))

    def test_the_state_is_read_before_and_after_the_plan_and_again_under_the_guard(self):
        plan_step = self.text.split('- name: Plan from the config', 1)[1].split('- name: Apply', 1)[0]
        self.assertEqual(plan_step.count('identity "$RUNNER_TEMP/shared-identity-'), 2)
        self.assertLess(plan_step.index('shared-identity-before'), plan_step.index(' plan -input=false'))
        self.assertLess(plan_step.index(' plan -input=false'), plan_step.index('shared-identity-after'))
        apply_step = self.text.split('- name: Apply the approved plan', 1)[1]
        self.assertLess(apply_step.index('shared_base_workflow.py apply'), apply_step.index('with_guard.py'))
        self.assertIn('shared_base_workflow.py guarded-apply', apply_step)
        self.assertNotIn('terraform -chdir=terraform/layers/shared-base apply', apply_step.replace('shared_base_workflow.py guarded-apply', ''))
        self.assertNotIn('-auto-approve', self.text)
        self.assertNotIn('2>/dev/null', plan_step.split('identity()', 1)[0] + 'x')                    # no error is swallowed into "absent"

    def test_the_review_is_stored_protected_under_its_own_digest_and_the_log_holds_no_value(self):
        plan_step = self.text.split('- name: Plan from the config', 1)[1].split('- name: Apply', 1)[0]
        for needed in ('shared/$BASE/base/reviews/$DIGEST.json', "--if-none-match '*'", '--server-side-encryption', 'sha256sum "$RUNNER_TEMP/shared-review.json"',
                       'protected, not in this log'):
            self.assertIn(needed, plan_step)
        self.assertNotIn('--show-values', self.text)
        self.assertNotIn('python3 scripts/operations/shared_base_workflow.py show', self.text)       # the workflow never runs show: values stay out of its log
        self.assertIn('--expect-sha256 $DIGEST', self.text)                                          # the instruction tells the reviewer to verify first


if __name__ == '__main__':
    unittest.main()
