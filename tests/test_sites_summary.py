"""The sites summary reports loaded and signed-in apart, from the journey's own result, and holds no secret."""
import json
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
import sites_summary as ss

DOMAIN = 'e1.example.org'


def good():
    return {'checks': {'admin_page_loaded': True, 'prereg_page_loaded': True, 'keycloak_admin_signed_in': True},
            'diagnostics': [
                {'step': 'admin', 'candidates': [{'url': 'https://admin.%s/?token=abc' % DOMAIN, 'status': 200, 'headers': {'server': 'nginx', 'set-cookie': 'S=SECRETVALUE'}}]},
                {'step': 'prereg', 'candidates': [{'url': 'https://prereg.%s/pre-registration-ui/' % DOMAIN, 'status': 200}]},
                {'step': 'Keycloak admin sign-in', 'host': 'iam.' + DOMAIN, 'final_url': 'https://iam.%s/auth/admin/master/console/#/master?code=zzz' % DOMAIN,
                 'candidates': [{'url': 'https://iam.%s/auth/admin/master/console/' % DOMAIN, 'status': 200, 'sign_in_form_present': True}]}],
            'runtime_accepted': False}


class Summary(unittest.TestCase):
    def test_loaded_and_signed_in_are_separate_and_only_keycloak_is_verified(self):
        by_name = {r['name']: r for r in ss.rows(good(), DOMAIN)}
        self.assertEqual((by_name['Admin console']['loaded'], by_name['Admin console']['sign_in']), (True, 'not tested'))
        self.assertEqual((by_name['Pre-registration']['loaded'], by_name['Pre-registration']['sign_in']), (True, 'not tested'))
        self.assertEqual((by_name['Keycloak admin console']['loaded'], by_name['Keycloak admin console']['sign_in']), (True, 'verified'))

    def test_full_urls_are_given_without_query_strings_fragments_or_headers(self):
        text = ss.render(good(), 'e1', 'chain-1', DOMAIN)
        self.assertIn('https://admin.e1.example.org/', text)
        self.assertIn('https://iam.e1.example.org/auth/admin/master/console/', text)
        for secret in ('abc', 'SECRETVALUE', 'zzz', 'token=', 'code=', 'set-cookie'):
            self.assertNotIn(secret, text)

    def test_a_failed_sign_in_or_missing_page_is_not_shown_as_verified(self):
        result = good()
        result['checks'] = {'admin_page_loaded': True}
        text_rows = {r['name']: r for r in ss.rows(result, DOMAIN)}
        self.assertEqual(text_rows['Keycloak admin console']['sign_in'], 'failed or not reached')
        self.assertFalse(text_rows['Pre-registration']['loaded'])

    def test_no_result_shows_nothing_as_loaded_and_the_text_says_it_is_not_accepted(self):
        text = ss.render(None, 'e1', 'chain-1', DOMAIN)
        self.assertNotIn('| yes |', text)
        self.assertNotIn('verified |', text.split('Sign-in |', 1)[1].split('"Loaded"', 1)[0])
        self.assertIn('runtime_accepted', text)
        self.assertIn('retrieve_credential.py --environment e1 --chain-id chain-1', text)   # how a password is obtained, never the password

    def event(self, **inputs):
        path = Path(tempfile.mkdtemp(), 'event.json')
        path.write_text(json.dumps({'inputs': inputs}))
        return str(path)

    def inventory(self, **data):
        base = {'environment': 'e1', 'binding': {'chain_id': 'chain-123456', 'run_id': '777000'}, 'listing_complete': True, 'errors': [],
                'owned': {'instances': [], 'volumes': []}, 'owned_count': 0, 'observed_at': '2026-11-21T13:00:00Z'}
        base.update(data)
        path = Path(tempfile.mkdtemp(), 'inventory.json')
        path.write_text(json.dumps(base))
        return str(path)

    def obs(self, path, **kw):
        values = dict(environment='e1', chain_id='chain-123456', run_id='777000')
        values.update(kw)
        return ss.observed(path, **values)

    def dispatched(self, operation, journey='success'):
        path = self.event(operation=operation, lifecycle_scope='rehearsal-and-teardown')            # every orchestrator dispatch carries this scope
        return ss.planned(path, journey), ss.render(good(), 'e1', 'chain-1', DOMAIN, path, journey=journey)

    def test_a_retained_deploy_never_says_it_will_be_torn_down(self):
        (state, sentence), text = self.dispatched('deploy')
        self.assertEqual(state, 'retain')
        self.assertIn('kept running', sentence)
        for wrong in ('is torn down after', 'expected to stop working', 'did **not** pass'):
            self.assertNotIn(wrong, text)
        self.assertIn('before the run\'s keep step finishes', sentence)

    def test_a_deploy_whose_journey_failed_is_kept_and_not_to_be_relied_on(self):
        for outcome in ('failure', 'cancelled'):
            (state, sentence), text = self.dispatched('deploy', outcome)
            self.assertEqual(state, 'retain')
            self.assertIn('did **not** pass', sentence)
            self.assertNotIn('expected to stop working', text)

    def test_a_rehearsal_reports_the_teardown_that_follows_and_that_it_can_fail(self):
        for outcome in ('success', 'failure'):
            (state, sentence), text = self.dispatched('start', outcome)
            self.assertEqual(state, 'teardown')
            self.assertIn('expected to stop working', sentence)
            self.assertIn('resources can remain', sentence)
            self.assertEqual('did **not** pass' in sentence, outcome == 'failure')
            self.assertIn('Observed final availability: not observed', text)
            for forbidden in ('Available after this run', 'available: yes', 'available: no', 'was not available', 'is available'):
                self.assertNotIn(forbidden, text)

    def test_resume_and_verify_leave_the_deployment_in_place(self):
        for operation in ('resume', 'verify'):
            for outcome in ('success', 'failure'):
                (state, sentence), text = self.dispatched(operation, outcome)
                self.assertEqual(state, 'retain', operation)
                self.assertIn('does not remove the environment', sentence)
                self.assertNotIn('expected to stop working', text)

    def test_a_development_run_without_an_operation_follows_only_a_retaining_scope(self):
        self.assertEqual(ss.planned(self.event(lifecycle_scope='deploy-and-verify'))[0], 'retain')
        self.assertEqual(ss.planned(self.event(lifecycle_scope='rehearsal-and-teardown'))[0], 'unknown')

    def test_an_unreadable_event_or_unknown_operation_is_an_unknown_outcome(self):
        for event in (self.event(), self.event(operation='something-new', lifecycle_scope='rehearsal-and-teardown'), '/nonexistent/event.json', ''):
            with self.subTest(event):
                self.assertEqual(ss.planned(event)[0], 'unknown')
        bad = Path(tempfile.mkdtemp(), 'event.json'); bad.write_text('not json')
        self.assertEqual(ss.planned(str(bad))[0], 'unknown')

    def test_only_a_bound_complete_error_free_consistent_inventory_makes_an_observation(self):
        gone = self.obs(self.inventory())
        remain = self.obs(self.inventory(owned={'instances': ['i-1'], 'volumes': ['vol-1', 'vol-2']}, owned_count=3))
        self.assertEqual((gone[0], remain[0]), ('gone', 'resources-remain'))
        self.assertIn('2026-11-21 13:00 UTC', gone[1])
        self.assertIn('3 resource(s)', remain[1])

    def test_an_inventory_for_another_environment_chain_or_run_is_not_an_observation(self):
        for name, path in {'other environment': self.inventory(environment='e2'),
                           'other chain': self.inventory(binding={'chain_id': 'chain-999999', 'run_id': '777000'}),
                           'other run': self.inventory(binding={'chain_id': 'chain-123456', 'run_id': '1'}),
                           'unbound': self.inventory(binding={}),
                           'no binding field': self.inventory(binding=None)}.items():
            with self.subTest(name):
                self.assertEqual(self.obs(path)[0], 'not-observed')
        self.assertEqual(ss.observed(self.inventory(), None, 'chain-123456')[0], 'not-observed')         # nothing to bind to

    def test_an_incomplete_erroring_or_inconsistent_inventory_never_reads_as_gone(self):
        cases = {'listing incomplete': self.inventory(listing_complete=False), 'listing flag missing': self.inventory(listing_complete=None),
                 'errors': self.inventory(errors=['instances: AccessDenied']), 'errors not a list': self.inventory(errors='none'),
                 'count disagrees': self.inventory(owned={'instances': ['i-1']}, owned_count=0),
                 'a read failed': self.inventory(owned={'instances': None}, owned_count=0),
                 'count not an int': self.inventory(owned_count='0'), 'negative': self.inventory(owned={'a': []}, owned_count=-1),
                 'no time': self.inventory(observed_at=''), 'bad time': self.inventory(observed_at='yesterday'),
                 'missing file': '/nonexistent.json'}
        for name, path in cases.items():
            with self.subTest(name):
                self.assertEqual(self.obs(path)[0], 'not-observed')

    def test_remaining_resources_are_never_presented_as_a_service_being_available(self):
        _, sentence = self.obs(self.inventory(owned={'instances': ['i-1']}, owned_count=1))
        self.assertIn('not a test of any service', sentence)
        self.assertIn('does not show that any site above is available or working', sentence)
        self.assertNotRegex(sentence, r'(?<!above )is available')

    def test_the_real_inventory_tool_output_binds_and_reads_back(self):
        sys.path.insert(0, str(KIT / 'scripts/implementation'))
        import aws_inventory
        import kit_environments as ke
        config = ke.load()
        env = next(iter(config['environments']))
        result = aws_inventory.inventory(env, config, lambda *a, **k: {'Reservations': [], 'Volumes': [], 'SecurityGroups': [], 'KeyPairs': [],
                                                                    'Addresses': [], 'NatGateways': [], 'ResourceRecordSets': []},
                                         binding={'chain_id': 'chain-123456', 'run_id': '777000'})
        path = Path(tempfile.mkdtemp(), 'inventory.json')
        path.write_text(json.dumps(result))
        self.assertEqual(ss.observed(str(path), env, 'chain-123456', '777000')[0], 'gone')
        self.assertEqual(ss.observed(str(path), env, 'chain-000000')[0], 'not-observed')
        self.assertEqual(ss.observed(str(path), 'other-env', 'chain-123456')[0], 'not-observed')

    def test_the_plan_and_the_observation_can_disagree_and_both_are_shown(self):
        text = ss.render(good(), 'e1', 'chain-123456', DOMAIN, self.event(operation='start', lifecycle_scope='rehearsal-and-teardown'),
                         self.inventory(owned={'instances': ['i-1', 'i-2']}, owned_count=2), '777000')
        self.assertIn('What happens next', text)
        self.assertIn('2 resource(s) owned by this environment remain', text)

    def test_the_command_reads_the_scope_from_the_actions_event_file(self):
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory, 'summary')
            env = dict(os.environ, GITHUB_STEP_SUMMARY=str(summary), GITHUB_EVENT_PATH=self.event(lifecycle_scope='rehearsal-and-teardown'))
            subprocess.run([sys.executable, str(KIT / 'scripts/operations/sites_summary.py'), '--environment', 'e1', '--chain-id', 'chain-1',
                            '--domain', DOMAIN, '--result', str(Path(directory, 'missing.json'))], capture_output=True, text=True, env=env, check=True)
            self.assertIn('What happens next', summary.read_text())
            self.assertIn('not observed', summary.read_text())

    def test_the_command_writes_the_step_summary_and_survives_a_missing_result(self):
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory, 'summary')
            env = dict(os.environ, GITHUB_STEP_SUMMARY=str(summary))
            result = subprocess.run([sys.executable, str(KIT / 'scripts/operations/sites_summary.py'), '--environment', 'e1', '--chain-id', 'chain-1',
                                     '--domain', DOMAIN, '--result', str(Path(directory, 'missing.json'))], capture_output=True, text=True, env=env)
            self.assertEqual(result.returncode, 0)
            self.assertIn('Sites and sign-ins', summary.read_text())
            self.assertIn('produced no result', summary.read_text())

    def test_the_journey_workflow_builds_the_summary_without_letting_it_decide_the_journey(self):
        text = (KIT / '.github/workflows/sandbox-kit-chain-small-vpn-journey.yml').read_text()
        block = text.split('- name: Sites and sign-ins summary', 1)[1].split('- name:', 1)[0]
        self.assertIn('if: always()', block)
        self.assertIn('continue-on-error: true', block)
        self.assertIn('JOURNEY: ${{ steps.journey.outcome }}', block)
        self.assertIn('--journey-outcome "$JOURNEY"', block)


if __name__ == '__main__':
    unittest.main()
