"""The operator check: a person's dispatch of this repository's branch, allowed by the repository permission GitHub reports for them now. GitHub's answers are
simulated in their documented shape; the live lookup with a job token was probed separately."""
import copy
from pathlib import Path
import subprocess
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))

import operator_stub
import orchestrator_actor as actor
from orchestrator_actor import ActorCheckFailure

REPOSITORY, BRANCH, LOGIN, USER = 'someone/fork', 'main', 'operator', 1234
CONFIG = {'github': {'repository': REPOSITORY, 'branch': BRANCH}}
EVENT = {'sender': {'login': LOGIN, 'id': USER, 'type': 'User'}, 'repository': {'full_name': REPOSITORY}}


def dispatch(**edit):
    actions = {'event_name': 'workflow_dispatch', 'repository': REPOSITORY, 'ref': 'refs/heads/' + BRANCH, 'actor': LOGIN, 'triggering_actor': LOGIN,
               'actor_id': str(USER)}
    actions.update(edit)
    return actions


class Operators(unittest.TestCase):
    def setUp(self):
        self.repository = operator_stub.Repository(operator=USER)

    def decide(self, lookup=None, actions=None, event=None, config=CONFIG):
        return actor.verify_actor(config, actions or dispatch(), event or EVENT, lookup or self.repository)

    def refused(self, code, **kwargs):
        with self.assertRaises(ActorCheckFailure) as caught:
            self.decide(**kwargs)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), code)

    def test_write_maintain_admin_and_a_custom_role_based_on_write_operate(self):
        for permission, role in (('write', 'write'), ('write', 'maintain'), ('admin', 'admin'), ('write', 'deployer-custom')):
            self.repository.grants[LOGIN] = (permission, role)
            self.assertEqual(self.decide()['role_name'], role)

    def test_read_triage_a_custom_role_based_on_read_and_no_access_do_not(self):
        for permission, role in (('read', 'read'), ('read', 'triage'), ('read', 'auditor-custom'), ('none', ''), ('', ''), (None, None), ('maintain', 'maintain')):
            self.repository.grants[LOGIN] = (permission, role)
            self.refused('insufficient')

    def test_the_role_name_never_grants_what_the_permission_does_not(self):
        self.repository.grants[LOGIN] = ('read', 'admin')
        self.refused('insufficient')

    def test_removal_downgrade_and_a_new_grant_take_effect_on_the_next_check(self):
        self.decide()
        for after in (('read', 'triage'), ('none', '')):
            self.repository.grants[LOGIN] = after
            self.refused('insufficient')
        del self.repository.grants[LOGIN]
        self.refused('insufficient')
        self.repository.grants[LOGIN] = ('write', 'maintain')
        self.decide()
        self.assertEqual(len(self.repository.calls), 5)

    def test_a_failed_malformed_or_foreign_answer_refuses_without_the_error_text(self):
        def raises(repository, login):
            raise RuntimeError('token ghs_secret')
        for lookup in (raises, lambda *a: {}, lambda *a: None, lambda *a: {'permission': 'admin'}):
            self.refused('lookup_failed', lookup=lookup)
        self.refused('identity', lookup=lambda *a: {'permission': 'admin', 'user': {'id': USER + 1, 'type': 'User'}})
        self.refused('identity', lookup=lambda *a: {'permission': 'admin', 'user': {'id': USER, 'type': 'Bot'}})

    def test_automation_identities_are_refused_before_any_lookup(self):
        for login, kind in (('github-actions[bot]', 'Bot'), ('some-app[bot]', 'Bot'), (LOGIN, 'Bot'), ('github-actions[bot]', 'User')):
            event = {'sender': {'login': login, 'id': USER, 'type': kind}, 'repository': {'full_name': REPOSITORY}}
            self.refused('automation', actions=dispatch(actor=login, triggering_actor=login), event=event)
        self.assertEqual(self.repository.calls, [])

    def test_a_rerun_by_anyone_but_the_original_dispatcher_is_refused_and_ones_own_rerun_is_checked_again(self):
        self.refused('identity', actions=dispatch(triggering_actor='colleague'))
        self.refused('automation', actions=dispatch(triggering_actor='github-actions[bot]'))
        self.assertEqual(self.repository.calls, [])
        self.decide()
        del self.repository.grants[LOGIN]
        self.refused('insufficient')                      # the same inputs re-run after removal

    def test_repository_branch_event_and_actor_conditions_stay(self):
        for edit in ({'event_name': 'push'}, {'event_name': 'schedule'}, {'repository': 'parent/kit'}, {'ref': 'refs/heads/other'}, {'ref': 'refs/tags/main'}):
            self.refused('scope', actions=dispatch(**edit))
        foreign = copy.deepcopy(EVENT)
        foreign['repository']['full_name'] = 'parent/kit'
        self.refused('scope', event=foreign)
        for edit in ({'actor': 'colleague'}, {'actor_id': '99'}):
            self.refused('identity', actions=dispatch(**edit))
        self.refused('identity', event={'repository': {'full_name': REPOSITORY}})
        self.assertEqual(self.repository.calls, [])

    def test_a_retained_id_list_only_narrows_and_never_grants(self):
        listed = lambda ids: {'github': dict(CONFIG['github'], authorized_actor_ids=ids)}
        self.decide(config=listed([USER]))
        for ids in ([], [999], [True], 'x', None):
            self.refused('not_listed', config=listed(ids))
        self.repository.grants[LOGIN] = ('read', 'read')                # listed, but only Read now
        self.refused('insufficient', config=listed([USER]))

    def test_the_lookup_uses_the_jobs_token_the_exact_endpoint_and_bounded_retries(self):
        seen, pauses = [], []

        def run(outcomes):
            def call(argv, **kwargs):
                seen.append(argv)
                outcome = outcomes.pop(0)
                if outcome == 'timeout':
                    raise subprocess.TimeoutExpired(argv, 60)
                return subprocess.CompletedProcess(argv, *outcome)
            return call
        good = (0, '{"permission": "read"}', '')
        self.assertEqual(actor.github_lookup(REPOSITORY, LOGIN, run([(1, '', 'HTTP 502'), 'timeout', good]), pauses.append), {'permission': 'read'})
        self.assertEqual((seen[0], len(seen), pauses), (['gh', 'api', 'repos/someone/fork/collaborators/operator/permission'], 3, [2, 5]))
        del seen[:], pauses[:]
        self.assertEqual(actor.github_lookup(REPOSITORY, LOGIN, run([good]), pauses.append), {'permission': 'read'})     # an answer is final, never retried
        self.assertEqual((len(seen), pauses), (1, []))
        with self.assertRaises(ActorCheckFailure) as caught:
            actor.github_lookup(REPOSITORY, LOGIN, run([(1, '', 'HTTP 403')] * 5), pauses.append)
        self.assertEqual(caught.exception.code, 'lookup_failed')


class Wiring(unittest.TestCase):
    """Every job that obtains cloud access runs the check first, and every step that runs it has the job's token."""
    def workflows(self):
        sys.path.insert(0, str(KIT / 'tests'))
        import workflow_graph
        return {path.name: workflow_graph.load(path) for path in sorted((KIT / '.github/workflows').glob('*.yml'))}

    def test_no_job_assumes_the_environment_role_without_the_operator_check(self):
        for name, workflow in self.workflows().items():
            for job_name, job in workflow['jobs'].items():
                uses = [step.get('uses', '') for step in job.get('steps', [])]
                if any('configure-aws-credentials' in u for u in uses):
                    checks = [n for n, u in enumerate(uses) if u == './.github/actions/verify-authorized-actor']
                    cloud = min(n for n, u in enumerate(uses) if 'configure-aws-credentials' in u)
                    self.assertTrue(checks and checks[0] < cloud, (name, job_name))

    def test_the_check_runs_for_every_event_with_only_the_jobs_own_token(self):
        import workflow_graph
        steps = workflow_graph.load(KIT / '.github/actions/verify-authorized-actor/action.yml')['runs']['steps']
        self.assertEqual([('if' in step, step['env']) for step in steps], [(False, {'GH_TOKEN': '${{ github.token }}'})])
        for path in (KIT / '.github/workflows').glob('*.yml'):
            self.assertNotRegex(path.read_text(), r'GH_TOKEN:\s*\$\{\{\s*secrets\.', path.name)

    def test_every_step_that_runs_the_check_from_python_has_the_token(self):
        import re
        scripts = re.compile(r'(?<!test_)(chain_authorization_dispatch|chain_cancel|orchestrator_preflight)\.py|deployment_lifecycle\.py (destroy-check|operation-check)')
        found = 0
        for name, workflow in self.workflows().items():
            for job_name, job in workflow['jobs'].items():
                for step in job.get('steps', []):
                    if scripts.search(step.get('run', '')):
                        found += 1
                        names = set()
                        for scope in (workflow, job, step):
                            names |= set(scope.get('env') or {})
                        self.assertTrue(names & {'GH_TOKEN', 'GITHUB_TOKEN'}, (name, job_name))
        self.assertGreaterEqual(found, 6)
        orchestrator = (KIT / '.github/workflows/sandbox-kit-orchestrator.yml').read_text()
        for operation in ('destroy-check', 'operation-check'):
            self.assertIn('deployment_lifecycle.py ' + operation, orchestrator)


if __name__ == '__main__':
    unittest.main()
