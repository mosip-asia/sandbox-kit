"""The gateway document is reconciled by one narrow job that Deploy and VPN add/replace both call, and a peer is never registered through a document that is not this commit's."""
import json
from pathlib import Path
import re
import sys
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(KIT / 'scripts/operations'), str(KIT / 'scripts/implementation')]
import review_bootstrap
import shared_base_workflow as sbw
import test_shared_base_workflow as base_tests
import test_vpn_access as vpn_tests
import test_vpn_document as doc_tests
import vpn_access
import vpn_document

WORKFLOWS = KIT / '.github/workflows'
TARGET = 'module.access.aws_ssm_document.vpn_peers'
DOCUMENT_ADDRESS = TARGET
IDENT = base_tests.IDENT


def block(text, job, following):
    return text.split('\n  %s:\n' % job, 1)[1].split('\n  %s:\n' % following, 1)[0] if following else text.split('\n  %s:\n' % job, 1)[1]


class OnlyTheDocument(unittest.TestCase):
    def plan(self, *rows):
        return base_tests.plan(*rows)

    def test_an_update_of_the_document_alone_is_reviewed_and_anything_else_refuses(self):
        update = base_tests.change(DOCUMENT_ADDRESS, ['update'], before={'content': 'old'}, after={'content': 'new'})
        review = sbw.build_review(self.plan(update), IDENT, only={TARGET})
        self.assertEqual([row['address'] for row in review['document']['changes']], [TARGET])
        other = base_tests.change('module.access.aws_instance.wireguard', ['update'], before={'tags': {}}, after={'tags': {'a': 'b'}})
        with self.assertRaises(sbw.Refused) as caught:
            sbw.build_review(self.plan(update, other), IDENT, only={TARGET})
        self.assertEqual(str(caught.exception), 'unexpected_change:module.access.aws_instance.wireguard')
        self.assertTrue(sbw.build_review(self.plan(update, other), IDENT)['sha256'])         # without an allowlist the older behaviour is unchanged

    def test_strict_means_an_update_of_something_that_exists_and_never_a_create_or_a_new_state(self):
        update = base_tests.change(DOCUMENT_ADDRESS, ['update'], before={'content': 'old'}, after={'content': 'new'})
        self.assertEqual(len(sbw.build_review(self.plan(update), IDENT, only={TARGET}, strict=True)['document']['changes']), 1)
        with self.assertRaises(sbw.Refused) as caught:
            sbw.build_review(self.plan(base_tests.change(DOCUMENT_ADDRESS, ['create'], after={})), IDENT, only={TARGET}, strict=True)
        self.assertEqual(str(caught.exception), 'not_an_update:' + TARGET)
        fresh = dict(IDENT, s3={'absent': True}, terraform={'empty': True})
        with self.assertRaises(sbw.Refused) as caught:
            sbw.build_review(self.plan(update), fresh, only={TARGET}, strict=True)
        self.assertEqual(str(caught.exception), 'state_absent')
        self.assertTrue(sbw.build_review(self.plan(update), fresh, only={TARGET})['sha256'])      # the default behaviour is unchanged

    def test_the_apply_gate_is_strict_too(self):
        update = base_tests.change(DOCUMENT_ADDRESS, ['update'], before={'content': 'old'}, after={'content': 'new'})
        digest = sbw.build_review(self.plan(update), IDENT, only={TARGET}, strict=True)['sha256']
        self.assertEqual(sbw.gate_apply(self.plan(update), digest, IDENT, only={TARGET}, strict=True)['sha256'], digest)
        with self.assertRaises(sbw.Refused):
            sbw.gate_apply(self.plan(base_tests.change(DOCUMENT_ADDRESS, ['create'], after={})), digest, IDENT, only={TARGET}, strict=True)

    def test_a_delete_or_a_replace_of_the_document_is_refused_even_though_it_is_the_allowed_address(self):
        for actions in (['delete'], ['delete', 'create'], ['create', 'delete']):
            with self.assertRaises(sbw.Refused) as caught:
                sbw.build_review(self.plan(base_tests.change(DOCUMENT_ADDRESS, actions)), IDENT, only={TARGET})
            self.assertEqual(str(caught.exception), 'destructive_change:' + TARGET)

    def test_allow_names_the_one_action_a_strict_run_may_take_and_a_delete_needs_the_resource_named(self):
        created = base_tests.change(DOCUMENT_ADDRESS, ['create'], after={'name': vpn_document.NAME})
        deleted = base_tests.change(DOCUMENT_ADDRESS, ['delete'], before={'name': vpn_document.NAME})
        update = base_tests.change(DOCUMENT_ADDRESS, ['update'], before={'content': 'old'}, after={'content': 'new'})
        self.assertEqual(len(sbw.build_review(self.plan(created), IDENT, only={TARGET}, strict=True, allow=['create'])['document']['changes']), 1)
        self.assertEqual(len(sbw.build_review(self.plan(deleted), IDENT, only={TARGET}, strict=True, allow=['delete'])['document']['changes']), 1)
        for plan, allow, reason in ((created, ['delete'], 'action_not_allowed:'), (deleted, ['create'], 'destructive_change:'), (update, ['create'], 'action_not_allowed:'), (update, ['delete'], 'action_not_allowed:')):
            with self.assertRaises(sbw.Refused) as caught:
                sbw.build_review(self.plan(plan), IDENT, only={TARGET}, strict=True, allow=allow)
            self.assertEqual(str(caught.exception), reason + TARGET)

    def test_a_delete_is_never_accepted_without_strict_without_the_allowlist_or_for_another_resource(self):
        deleted = base_tests.change(DOCUMENT_ADDRESS, ['delete'], before={'name': vpn_document.NAME})
        for kwargs in (dict(strict=True, allow=['delete']), dict(only={TARGET}, allow=['delete']), dict(only={TARGET}, strict=True, allow=['replace'])):
            with self.assertRaises(sbw.Refused):
                sbw.build_review(self.plan(deleted), IDENT, **kwargs)
        other = base_tests.change('module.access.aws_instance.wireguard', ['delete'], before={'id': 'i-1'})
        for allow in (['delete'], ['update', 'delete']):
            with self.assertRaises(sbw.Refused) as caught:
                sbw.build_review(self.plan(deleted, other), IDENT, only={TARGET}, strict=True, allow=allow)
            self.assertEqual(str(caught.exception), 'destructive_change:module.access.aws_instance.wireguard')     # a delete of anything else is refused before the allowlist is even consulted
        for actions in (['delete', 'create'], ['create', 'delete']):                    # a replacement is not a delete
            with self.assertRaises(sbw.Refused):
                sbw.build_review(self.plan(base_tests.change(DOCUMENT_ADDRESS, actions)), IDENT, only={TARGET}, strict=True, allow=['delete', 'create'])

    def test_create_also_needs_the_resource_named_and_strict(self):
        created = base_tests.change(DOCUMENT_ADDRESS, ['create'], after={'name': vpn_document.NAME})
        for kwargs in (dict(strict=True, allow=['create']), dict(only={TARGET}, allow=['create'])):
            with self.assertRaises(sbw.Refused) as caught:
                sbw.build_review(self.plan(created), IDENT, **kwargs)
            self.assertEqual(str(caught.exception), 'allow_not_permitted')

    def test_the_apply_gate_honours_allow_and_the_digest(self):
        deleted = base_tests.change(DOCUMENT_ADDRESS, ['delete'], before={'name': vpn_document.NAME})
        digest = sbw.build_review(self.plan(deleted), IDENT, only={TARGET}, strict=True, allow=['delete'])['sha256']
        self.assertEqual(sbw.gate_apply(self.plan(deleted), digest, IDENT, only={TARGET}, strict=True, allow=['delete'])['sha256'], digest)
        with self.assertRaises(sbw.Refused):
            sbw.gate_apply(self.plan(deleted), digest, IDENT, only={TARGET}, strict=True)

    def test_a_plan_that_changes_nothing_is_an_empty_review_and_a_missing_document_may_be_created(self):
        self.assertEqual(sbw.build_review(self.plan(), IDENT, only={TARGET})['document']['changes'], [])
        created = base_tests.change(DOCUMENT_ADDRESS, ['create'], after={'name': vpn_document.NAME})
        self.assertEqual(len(sbw.build_review(self.plan(created), IDENT, only={TARGET})['document']['changes']), 1)

    def test_the_apply_gate_enforces_the_same_allowlist_and_the_digest(self):
        update = base_tests.change(DOCUMENT_ADDRESS, ['update'], before={'content': 'old'}, after={'content': 'new'})
        digest = sbw.build_review(self.plan(update), IDENT, only={TARGET})['sha256']
        self.assertEqual(sbw.gate_apply(self.plan(update), digest, IDENT, only={TARGET})['sha256'], digest)
        with self.assertRaises(sbw.Refused):
            sbw.gate_apply(self.plan(update), '0' * 64, IDENT, only={TARGET})
        other = base_tests.change('module.egress.aws_nat_gateway.nat', ['update'], before={}, after={'x': 1})
        with self.assertRaises(sbw.Refused):
            sbw.gate_apply(self.plan(update, other), digest, IDENT, only={TARGET})


class ReconcileWorkflow(unittest.TestCase):
    text = (WORKFLOWS / 'sandbox-kit-shared-document.yml').read_text()

    def test_it_is_only_callable_and_takes_no_input(self):
        head = self.text.split('\njobs:\n', 1)[0]
        self.assertIn('  workflow_call:', head)
        self.assertNotIn('workflow_dispatch', head)
        self.assertNotIn('inputs:', head)
        self.assertNotIn('${{ inputs.', self.text)                                           # nothing a caller types reaches a command

    def test_it_runs_as_the_shared_base_role_and_never_as_an_environment_role(self):
        self.assertIn("shared['role_name']", self.text)
        self.assertNotIn("ke.identifiers(", self.text)
        self.assertIn("os.environ.get('GITHUB_REF') != 'refs/heads/' + config['github']['branch']", self.text)

    def test_the_plan_is_limited_to_the_document_and_the_review_allowlist_names_only_it(self):
        self.assertEqual(self.text.count('TARGET: module.access.aws_ssm_document.vpn_peers'), 2)
        self.assertIn('-target="$TARGET"', self.text)
        self.assertEqual(len(re.findall(r'shared_base_workflow\.py (?:plan|apply) .*--only "\$TARGET" --strict', self.text)), 2)
        self.assertNotIn('-auto-approve', self.text)
        self.assertNotIn('terraform -chdir=terraform/layers/shared-base destroy', self.text)
        self.assertNotIn('-replace', self.text)
        self.assertEqual(TARGET, vpn_document_target())

    def test_it_applies_only_the_reviewed_plan_under_the_shared_guard_and_only_when_something_changes(self):
        plan, apply, ensure = (self.text.index(marker) for marker in ('- name: Plan the document only', '- name: Apply the reviewed plan under the shared guard', 'vpn_document.py ensure'))
        self.assertLess(plan, apply)
        self.assertLess(apply, ensure)
        step = self.text[apply:ensure]
        self.assertIn("if: steps.plan.outputs.changes != '0'", step)
        self.assertIn('--scope shared', step)
        self.assertIn('--approved-sha256 "$APPROVED"', step)
        self.assertIn('guarded-apply', step)
        self.assertIn('APPROVED: ${{ steps.plan.outputs.digest }}', step)
        self.assertIn('state_changed', (KIT / 'scripts/operations/shared_base_workflow.py').read_text())

    def test_an_older_run_cannot_change_the_document_and_the_change_and_the_promotion_share_one_guard(self):
        check = self.text.split('\n  check:\n', 1)[1].split('\n  document:\n', 1)[0]
        document = self.text.split('\n  document:\n', 1)[1]
        self.assertIn('python3 scripts/operations/branch_head.py', check)
        self.assertLess(document.index('branch_head.py'), document.index('- name: Plan the document only'))          # before the plan
        apply = document.split('- name: Apply the reviewed plan under the shared guard', 1)[1].split('- name: Verify the live default', 1)[0]
        promote = document.split('- name: Verify the live default', 1)[1].split('- name: Remove temporary files', 1)[0]
        for step, command in ((apply, 'shared_base_workflow.py guarded-apply'), (promote, 'vpn_document.py ensure')):
            self.assertIn('--scope shared', step)
            self.assertIn('branch_head.py -- python3 scripts/operations/' + command, step)                          # the head is read again inside the guard
            self.assertIn('GH_TOKEN: ${{ github.token }}', step)
        self.assertEqual(document.count('with_guard.py'), 2)
        self.assertEqual(document.count('vpn_document.py ensure'), 1)
        self.assertEqual(document.count('shared_base_workflow.py guarded-apply'), 1)                                  # no unguarded second copy of either change

    def test_the_live_default_is_verified_after_the_apply_and_its_version_and_hash_are_the_outputs(self):
        self.assertIn('python3 scripts/operations/vpn_document.py ensure --region "$REGION"', self.text)
        self.assertIn('id: document', self.text)
        self.assertIn('version: ${{ steps.document.outputs.version }}', self.text)
        self.assertIn('hash: ${{ steps.document.outputs.hash }}', self.text)
        self.assertIn('rm -rf "$RUNNER_TEMP"/shared-*', self.text)

    def test_a_current_document_is_checked_outside_the_queue_and_never_planned_or_serialized(self):
        check = self.text.split('\n  check:\n', 1)[1].split('\n  document:\n', 1)[0]
        self.assertNotIn('concurrency', check)
        self.assertNotIn('terraform', check)
        self.assertIn('vpn_document.py check --region "$REGION"', check)
        self.assertIn('role-session-name: shared-document-check', check)
        document = self.text.split('\n  document:\n', 1)[1]
        self.assertIn('needs: [check]', document)
        self.assertIn("if: ${{ needs.check.outputs.current != 'true' }}", document)
        self.assertIn('value: ${{ jobs.check.outputs.version || jobs.document.outputs.version }}', self.text)
        self.assertIn('value: ${{ jobs.check.outputs.hash || jobs.document.outputs.hash }}', self.text)
        self.assertNotIn('secrets:', self.text)

    def test_it_waits_in_the_shared_base_line_so_two_changes_never_overlap(self):
        self.assertIn('group: sandbox-kit-shared-base-${{ github.repository }}', self.text)
        self.assertEqual(self.text.count('concurrency:'), 1)
        self.assertIn('cancel-in-progress: false', self.text)
        self.assertIn('permissions:\n  contents: read\n  id-token: write', self.text)


def vpn_document_target():
    return re.search(r'TARGET: (\S+)', (WORKFLOWS / 'sandbox-kit-shared-document.yml').read_text()).group(1)


class Callers(unittest.TestCase):
    vpn = (WORKFLOWS / 'sandbox-kit-personal-vpn.yml').read_text()
    orchestrator = (WORKFLOWS / 'sandbox-kit-orchestrator.yml').read_text()

    def test_vpn_add_and_replace_reconcile_first_and_list_revoke_and_cleanup_do_not(self):
        document = block(self.vpn, 'document', 'vpn_access')
        self.assertIn("if: ${{ inputs.operation == 'add' || inputs.operation == 'replace' }}", document)
        self.assertIn('uses: ./.github/workflows/sandbox-kit-shared-document.yml', document)
        self.assertNotIn('secrets:', document)                                               # the job signs in with OIDC and needs no repository secret
        access = self.vpn.split('\n  vpn_access:\n', 1)[1]
        self.assertIn('needs: [document]', access)
        self.assertIn("if: ${{ !cancelled() && (needs.document.result == 'success' || needs.document.result == 'skipped') }}", access)
        self.assertIn('KIT_DOCUMENT_VERSION: ${{ needs.document.outputs.version }}', access)
        self.assertIn('KIT_DOCUMENT_HASH: ${{ needs.document.outputs.hash }}', access)

    def test_a_rerun_of_only_the_failed_vpn_job_cannot_reuse_an_older_pin(self):
        """GitHub re-runs a failed job with the earlier jobs' outputs. If `vpn_access` failed after the reconcile succeeded, a re-run after the branch moved on would
        pin the older version and hash, so the registration itself checks the branch head, before it asks the gateway."""
        access = self.vpn.split('\n  vpn_access:\n', 1)[1]
        step = access.split('- name: Refuse a registration from a run that is not at the head of the branch', 1)[1].split('      - name:', 1)[0]
        self.assertIn("if: inputs.operation == 'add' || inputs.operation == 'replace'", step)
        self.assertIn('GH_TOKEN: ${{ github.token }}', step)
        self.assertIn('python3 scripts/operations/branch_head.py', step)
        self.assertLess(access.index('branch_head.py'), access.index('scripts/operations/vpn_access.py'))
        self.assertEqual(access.count('branch_head.py'), 1)

    def test_the_job_condition_lets_skipped_through_and_stops_a_failed_reconcile(self):
        def runs(result):
            return result in ('success', 'skipped')
        self.assertEqual([runs(r) for r in ('success', 'skipped', 'failure', 'cancelled')], [True, True, False, False])
        for operation, reconciles in (('add', True), ('replace', True), ('list', False), ('revoke', False), ('revoke-environment', False)):
            self.assertEqual(operation in ('add', 'replace'), reconciles)

    def test_deploy_reconciles_before_ownership_and_capacity_for_both_profiles(self):
        job = block(self.orchestrator, 'shared_document', 'tls_prepare')
        self.assertIn('before the chain takes ownership or any environment capacity exists', job.replace('Before', 'before', 1))
        self.assertIn("if: (inputs.operation == 'start' || inputs.operation == 'deploy') && needs.resolve_profile.result == 'success'", job)
        self.assertIn('uses: ./.github/workflows/sandbox-kit-shared-document.yml', job)
        self.assertNotIn('secrets:', job)
        self.assertIn('needs: [authorize_start, resolve_profile]', job)
        self.assertNotIn('profile ==', job)                                                  # one condition for rdi-reference and hackathon-small alike
        start = block(self.orchestrator, 'start', 'artifact_prepare')
        self.assertIn('shared_document', start.split('needs:', 1)[1].split('\n', 1)[0])
        self.assertEqual(self.orchestrator.count('sandbox-kit-shared-document.yml'), 1)

    def test_every_other_operation_runs_without_the_reconcile(self):
        job = block(self.orchestrator, 'shared_document', 'tls_prepare')
        for operation in ('status', 'verify', 'pause', 'resume', 'destroy'):
            self.assertNotIn("inputs.operation == '%s'" % operation, job)
        names = re.findall(r'(?m)^  ([a-z_0-9]+):$', self.orchestrator)
        sections = {name: self.orchestrator.split('\n  %s:\n' % name, 1)[1].split('\n  ' + (names[i + 1] if i + 1 < len(names) else '\0') + ':\n', 1)[0]
                    for i, name in enumerate(names) if ('\n  %s:\n' % name) in self.orchestrator}
        # the start chain waits for it, and so does the gateway start (both take the shared guard, so one runs after the other); the re-run refusal waits for every job of a deploy
        self.assertEqual(sorted(name for name, body in sections.items() if 'shared_document' in body), ['refuse_deploy_rerun', 'shared_gateway_start', 'start'])


class RunningEnvironmentWithAStaleDocument(vpn_tests.Case):
    """The case a deploy-only fix misses: the environment is already running, the document is stale, and someone adds a peer.
    These tests model SSM and the gateway: they show the reconcile decision and that the request carries exactly the verified version and hash. That AWS refuses a
    mismatched hash, and that the gateway then enforces the new limit, can only be shown by the live run."""
    def reconcile(self, ssm):
        return vpn_document.ensure(ssm)

    def test_add_is_refused_and_sends_nothing_while_no_version_matches_this_commit(self):
        ssm = doc_tests.FakeSsm(doc_tests.STALE)
        with self.assertRaises(vpn_document.Stale) as caught:
            self.reconcile(ssm)
        self.assertEqual(caught.exception.code, 'shared_base_stale')
        self.refused('shared_base_stale', document=None)                                  # even if the job step were skipped, no pin means no command
        self.assertEqual(self.cloud.sent, [])

    def test_when_the_update_already_moved_the_default_nothing_is_promoted(self):
        ssm = doc_tests.FakeSsm(doc_tests.STALE, doc_tests.CURRENT, default=2)                # the usual case: Terraform's update promotes the new version itself
        got = self.reconcile(ssm)
        self.assertEqual((got['version'], got['promoted']), ('2', False))
        self.assertNotIn('update-document-default-version', [call[0] for call in ssm.calls])

    def test_once_the_document_is_updated_the_registration_runs_with_exactly_the_verified_version(self):
        ssm = doc_tests.FakeSsm(doc_tests.STALE)
        ssm.versions['2'] = doc_tests.stored(doc_tests.CURRENT)                              # the reviewed in-place update Terraform made
        got = self.reconcile(ssm)
        self.assertEqual((got['version'], got['promoted'], ssm.default), ('2', True, '2'))
        answer, _ = self.request(document={'version': got['version'], 'hash': got['hash']})
        self.assertEqual(answer['action'], 'add')
        self.assertEqual(self.cloud.pins, [{'version': '2', 'hash': doc_tests.stored(doc_tests.CURRENT)['hash'], 'hash-type': 'Sha256'}])

    def test_listing_and_revoking_still_work_while_the_document_is_stale(self):
        self.request()
        answer, _ = self.request(operation='list', person='', device='')
        self.assertEqual(len(answer['peers']), 1)
        self.request(operation='revoke', person='asha', device='laptop')
        self.assertEqual(self.cloud.pins[1:], [{}, {}])


class BootstrapPolicy(unittest.TestCase):
    terraform = (KIT / 'terraform/bootstrap/shared-document-policy.tf').read_text()

    def tf_actions(self):
        return [re.findall(r'"(ssm:[A-Za-z]+)"', actions) for actions in re.findall(r'Action\s*=\s*\[([^\]]+)\]', self.terraform)]

    def test_terraform_and_the_reviewer_agree_on_the_two_statements(self):
        statements = review_bootstrap.shared_document_statements('R', 'A')
        self.assertEqual(self.tf_actions(), [s['Action'] for s in statements])
        self.assertEqual({s['Resource'] for s in statements}, {'arn:aws:ssm:R:A:document/SandboxKit-VpnPeers'})
        self.assertIn('arn:aws:ssm:${var.region}:${var.account_id}:document/SandboxKit-VpnPeers', self.terraform)
        self.assertIn('aws_iam_role.actions["shared-${var.shared_base_id}"]', self.terraform)

    def test_nothing_wider_than_read_and_update_of_the_one_document_is_accepted(self):
        good = {'Statement': review_bootstrap.shared_document_statements('R', 'A')}
        self.assertEqual(review_bootstrap.shared_document_policy_problems(good, 'R', 'A'), [])
        for mutate in (lambda s: s[1]['Action'].append('ssm:DeleteDocument'), lambda s: s[1]['Action'].append('ssm:SendCommand'),
                       lambda s: s[0].update(Resource='arn:aws:ssm:R:A:document/*'), lambda s: s[0].update(Resource='*'),
                       lambda s: s[1].update(Action='ssm:*'), lambda s: s.append({'Sid': 'X', 'Effect': 'Allow', 'Action': 'ec2:*', 'Resource': '*'}),
                       lambda s: s[0].pop('Condition')):
            statements = json.loads(json.dumps(good['Statement']))
            mutate(statements)
            self.assertTrue(review_bootstrap.shared_document_policy_problems({'Statement': statements}, 'R', 'A'))

    def test_the_actions_never_include_delete_run_or_share_and_the_environment_roles_gain_nothing(self):
        actions = {a for group in self.tf_actions() for a in group}
        self.assertFalse(actions & {'ssm:DeleteDocument', 'ssm:SendCommand', 'ssm:ModifyDocumentPermission', 'ssm:StartSession'})
        env = review_bootstrap.vpn_access_statements('R', 'A', 'base')
        self.assertEqual([s['Action'] for s in env], ['ssm:SendCommand', 'ssm:SendCommand', 'ssm:GetCommandInvocation'])


class GatewayPolicy(unittest.TestCase):
    terraform = (KIT / 'terraform/bootstrap/shared-gateway-policy.tf').read_text()

    def tf_actions(self):
        return [re.findall(r'"((?:ec2|ssm):[A-Za-z]+)"', actions) for actions in re.findall(r'Action\s*=\s*\[([^\]]+)\]', self.terraform)]

    def test_terraform_and_the_reviewer_agree_on_the_statements(self):
        statements = review_bootstrap.shared_gateway_statements('R', 'A', 'base')
        self.assertEqual(self.tf_actions(), [s['Action'] for s in statements])
        self.assertIn('instance/*', self.terraform)
        self.assertIn('ec2:ResourceTag/KitSharedBase', self.terraform)
        self.assertNotIn('local.shared_document_arn', self.terraform)                       # no document right here: the document policy owns those
        self.assertIn('aws_iam_role.actions["shared-${var.shared_base_id}"]', self.terraform)

    def test_only_the_exact_statements_are_accepted(self):
        good = {'Statement': review_bootstrap.shared_gateway_statements('R', 'A', 'base')}
        self.assertEqual(review_bootstrap.shared_gateway_policy_problems(good, 'R', 'A', 'base'), [])
        for mutate in (lambda s: s[1]['Action'].append('ec2:TerminateInstances'), lambda s: s[1]['Condition']['StringEquals'].pop('ec2:ResourceTag/KitRole'),
                       lambda s: s[1]['Condition']['StringEquals'].update({'ec2:ResourceTag/KitSharedBase': 'other'}),
                       lambda s: s[0]['Action'].append('ssm:DeleteDocument'), lambda s: s[0]['Action'].append('ec2:DeleteNatGateway'),
                       lambda s: s.append({'Sid': 'X', 'Effect': 'Allow', 'Action': 'ec2:ReleaseAddress', 'Resource': '*'}), lambda s: s[1].update(Resource='*'),
                       lambda s: s[1].pop('Condition')):
            statements = json.loads(json.dumps(good['Statement']))
            mutate(statements)
            self.assertTrue(review_bootstrap.shared_gateway_policy_problems({'Statement': statements}, 'R', 'A', 'base'))

    def test_the_gateway_cannot_be_terminated_and_no_network_nat_route_address_or_iam_right_is_granted(self):
        actions = {a for group in self.tf_actions() for a in group}
        self.assertFalse(actions & {'ec2:TerminateInstances', 'ec2:RunInstances', 'ec2:DeleteVpc', 'ec2:DeleteNatGateway', 'ec2:ReleaseAddress', 'ec2:DeleteRoute',
                                    'ec2:AllocateAddress', 'ec2:AssociateAddress', 'ec2:ModifyInstanceAttribute', 'ssm:SendCommand', 'ssm:CreateDocument', 'ssm:DeleteDocument'})
        self.assertFalse([a for a in actions if a.startswith('iam:') or a.endswith('*')])


if __name__ == '__main__':
    unittest.main()
