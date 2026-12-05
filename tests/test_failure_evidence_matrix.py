"""The failure-evidence matrix: for every stage of the RDI chain, where a real failure becomes readable output and retained evidence, tested through the actual wiring.

REAL: the workflow files (parsed), cluster_phase_diagnostics.main (collection, structured findings, printed tail, retention call), small_vpn_journey.journey_record, aws_inventory.inventory,
chain_abandon.main, safe_diagnostics, credential_redaction/diag_safety with the lab switch in both modes, the orchestrator job model (tests/workflow_graph.py).
SIMULATED: the protected store (the retained files are captured), the failure logs' text, the AWS reads, the chain state.
NOT proven: any live behaviour; GitHub Actions' own secret masking, which application code cannot disable and which may still replace registered secret values in a displayed log."""
import contextlib
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_abandon
import cluster_phase_diagnostics as cpd
import credential_redaction
import kit_environments as ke

REFERENCE = ke.reference()['id']
import workflow_graph as graph

WORKFLOWS = KIT / '.github/workflows'
ORCHESTRATOR = graph.load(WORKFLOWS / 'sandbox-kit-orchestrator.yml')
FAILURE_LINE = 'RuntimeError: Main IAM token handoff failed (token HTTP 404 via envoy; realm HTTP 404 via nginx)'
TAIL = ['line %d ordinary diagnostic text exit 137 at 10.100.0.%d' % (n, n % 250) for n in range(120)]
LOG = '\n'.join(['Guard acquired: environment/' + REFERENCE] + TAIL + ['Error: Provider produced inconsistent result: a=1 p=2 s=4 u=6', FAILURE_LINE, 'Guard released'])


def steps(workflow_file):
    return [(job_name, step) for job_name, job in graph.load(WORKFLOWS / workflow_file)['jobs'].items() for step in job.get('steps') or []]


def step(workflow_file, pattern):
    found = [s for _, s in steps(workflow_file) if re.search(pattern, s.get('name') or '')]
    assert found, (workflow_file, pattern)
    return found[0]


# stage -> the orchestrator jobs, the reusable workflow, the step that makes the failure readable, the step that retains evidence (None = a stated gap), and which profiles use it
MATRIX = (
    ('platform review', ('platform_review',), 'sandbox-kit-chain-cluster-review.yml', r'Print the bounded run log on failure', None, 'both'),
    ('platform plan', ('platform_plan',), 'sandbox-kit-chain-cluster-plan.yml', r'Print masked cluster failure tail', r'Print masked cluster failure tail', 'both'),
    ('platform apply', ('platform_apply',), 'sandbox-kit-chain-cluster-apply.yml', r'Print masked cluster failure tail', r'Print masked cluster failure tail', 'both'),
    ('mosip review', ('mosip_review', 'mosip_review_r1'), 'sandbox-kit-chain-cluster-review.yml', r'Print masked MOSIP review failure', r'Print masked MOSIP review failure', 'both'),
    ('mosip plan', ('mosip_plan', 'mosip_plan_r1'), 'sandbox-kit-chain-cluster-plan.yml', r'Print masked cluster failure tail', r'Print masked cluster failure tail', 'both'),
    ('mosip apply and recovery', ('mosip_apply', 'mosip_apply_r1', 'mosip_apply_r4'), 'sandbox-kit-chain-cluster-apply.yml', r'Print masked cluster failure tail', r'Print masked cluster failure tail', 'both'),
    ('verification', ('verify', 'resume_verify'), 'sandbox-kit-chain-cluster-verify.yml', r'Print masked verification failure tail', r'Print masked verification failure tail', 'both'),
    ('pause and resume apply', ('pause_apply', 'resume_apply'), 'sandbox-kit-chain-capacity-apply.yml', r'Print masked failure tail and retain', r'Print masked failure tail and retain', 'both'),
    ('teardown apply', ('teardown_apply', 'end_teardown_apply'), 'sandbox-kit-chain-capacity-apply.yml', r'Print masked failure tail and retain', r'Print masked failure tail and retain', 'both'),
    ('journeys (admin page, pre-registration page, Keycloak admin sign-in)', ('vpn_journey',), 'sandbox-kit-chain-small-vpn-journey.yml', r'Sites and sign-ins summary', None, 'both'),
)


class Workflows(unittest.TestCase):
    def test_every_stage_has_a_failure_step_that_runs_on_failure_and_the_stated_retention(self):
        for name, jobs, workflow, readable, retained, _ in MATRIX:
            with self.subTest(stage=name):
                for job in jobs:
                    self.assertEqual(ORCHESTRATOR['jobs'][job]['uses'].rsplit('/', 1)[-1], workflow, job)
                shown = step(workflow, readable)
                self.assertRegex(str(shown.get('if', '')), r'failure\(\)|always\(\)', name)
                if retained:
                    self.assertRegex(str(step(workflow, retained).get('if', '')), r'failure\(\)', name)

    def test_the_new_failure_steps_are_non_gating_and_run_before_the_secrets_are_removed(self):
        for workflow, pattern in (('sandbox-kit-chain-capacity-apply.yml', r'Print masked failure tail and retain'),
                                  ('sandbox-kit-chain-cluster-verify.yml', r'Print masked verification failure tail')):
            listing = [s.get('name') or '' for _, s in steps(workflow)]
            shown = step(workflow, pattern)
            self.assertIs(shown.get('continue-on-error'), True, workflow)
            self.assertLess(next(i for i, n in enumerate(listing) if re.search(pattern, n)), next(i for i, n in enumerate(listing) if re.search('Remove temporary secrets|Disconnect and remove', n)))
            self.assertIn('cluster_phase_diagnostics.py', shown['run'])

    def test_reviews_and_lifecycle_reviews_without_a_failure_step_say_their_failure_in_one_fixed_label(self):
        """Gate refusals print `Chain gate refused at <phase>` and reviews raise a phase label; there is no value to mask. Stated here so the gap is explicit."""
        for script in ('chain_gate.py', 'chain_apply.py', 'reference_review_runner.py'):
            self.assertIn('phase', (KIT / 'scripts/operations' / script).read_text(), script)
        for workflow in ('sandbox-kit-chain-teardown-review.yml', 'sandbox-kit-inventory.yml', 'sandbox-kit-chain-abandon.yml', 'sandbox-kit-chain-capacity-lifecycle-review.yml'):
            self.assertFalse([s for _, s in steps(workflow) if re.search(r'fail', s.get('name') or '', re.I)], workflow)


class CleanupIsNeverBlocked(unittest.TestCase):
    OUTPUTS = {'authorize_start': {'reference': 'true', 'esignet_enabled': 'false'}}

    def test_for_every_stage_job_that_fails_after_capacity_the_teardown_inventory_and_release_still_run(self):
        stage_jobs = [j for j in ORCHESTRATOR['jobs'] if re.match(r'(hosts_|obs_|ranch_|platform_|mosip_|verify|pause_|resume_|vpn_journey|routing_diag|net_diag|esignet_)', j)]
        base = graph.simulate(ORCHESTRATOR, {'operation': 'start', 'diagnostic': 'none', 'hold_before_platform': False}, self.OUTPUTS)
        self.assertEqual(base['abandon'], 'success')
        for job in stage_jobs:
            if base.get(job) != 'success':
                continue
            result = graph.simulate(ORCHESTRATOR, {'operation': 'start', 'diagnostic': 'none', 'hold_before_platform': False}, self.OUTPUTS, {job: 'failure'})
            with self.subTest(failing=job):
                self.assertEqual((result['teardown_review'], result['teardown_plan'], result['teardown_apply'], result['inventory'], result['abandon']), ('success',) * 5)


class Wiring(unittest.TestCase):
    """cluster_phase_diagnostics.main for every stage it serves, in both modes and for an environment of each profile."""
    STAGES = ('hosts', 'observation', 'rancher', 'platform', 'mosip', 'capacity', 'teardown', 'pause', 'resume')

    def setUp(self):
        self.addCleanup(credential_redaction.set_sensitive_debug, False)
        credential_redaction.set_sensitive_debug(False)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def run_main(self, stage, flag, environment=REFERENCE, action=None, logs=None):
        work = Path(tempfile.mkdtemp(dir=self.root))
        for name, text in (logs if logs is not None else {'stage.log': LOG, 'init-machines.log': 'terraform init: ' + FAILURE_LINE}).items():
            (work / name).write_text(text)
        config = dict(ke.load())
        config.pop('allow_sensitive_debug_logs', None)
        if flag is not None:
            config['allow_sensitive_debug_logs'] = flag
        retained, out, stores = {}, io.StringIO(), []
        argv = ['--environment', environment, '--chain-id', 'chain-1', '--stage', stage, '--attempt', '2', '--work', str(work)] + (['--action', action] if action else [])
        with mock.patch.object(ke, 'load', return_value=config), \
                mock.patch('chain_authorization_dispatch.authorization_store', side_effect=lambda env, cfg: stores.append(env) or object()), \
                mock.patch.object(cpd, 'retain_diagnostics', side_effect=lambda env, chain, st, attempt, files, **kw: retained.update(files, _call=(env, chain, st, attempt, kw.get('action'))) or {}), \
                mock.patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': str(self.root / 'summary.md')}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            cpd.main(argv)
        return out.getvalue(), retained, stores

    def test_every_stage_prints_the_failure_text_and_retains_under_its_own_stage_in_both_profiles_and_both_modes(self):
        for environment in (REFERENCE, 'hackathon-small'):                           # rdi-reference and the hackathon profile
            for stage in self.STAGES:
                for flag in (None, False, True):
                    with self.subTest(environment=environment, stage=stage, flag=flag):
                        output, retained, stores = self.run_main(stage, flag, environment)
                        self.assertIn('Provider produced inconsistent result', output)
                        self.assertIn('exit 137', output)
                        self.assertEqual(stores, [environment])
                        self.assertEqual(retained['_call'], (environment, 'chain-1', stage, 2, 'diagnostics'))
                        self.assertIn('init-machines.log', retained) if stage in ('capacity', 'teardown', 'pause', 'resume') else None
                        self.assertEqual(retained['stage.log'].decode(), LOG)           # what is retained is the log as the stage wrote it
                        if flag is True:
                            self.assertIn(FAILURE_LINE, output)
                            self.assertIn('a=1 p=2 s=4 u=6', output)
                            self.assertIn('NOT MASKED', output)
                            self.assertNotIn('<redacted>', output)
                        else:
                            self.assertIn('live credentials masked', output)
                            self.assertNotIn('NOT MASKED', output)

    def test_the_verify_action_retains_under_mosip_verify_and_not_under_the_apply_diagnostics_key(self):
        _, retained, _ = self.run_main('mosip', True, action='verify')
        self.assertEqual(retained['_call'], (REFERENCE, 'chain-1', 'mosip', 2, 'verify'))

    def test_the_teardown_failure_beyond_the_old_forty_line_tail_is_now_shown_and_retained(self):
        """The workflow printed the last 40 lines of stage.log; a Terraform error earlier in a long destroy log was lost from the display."""
        long = '\n'.join(['destroy error: DependencyViolation sg-0123456789abcdef0'] + ['refreshing state line %d' % n for n in range(90)])
        output, retained, _ = self.run_main('teardown', False, logs={'stage.log': long})
        self.assertIn('DependencyViolation sg-0123456789abcdef0', output)
        self.assertEqual(retained['stage.log'].decode(), long)

    def test_a_diagnostic_that_cannot_run_exits_non_zero_and_the_new_workflow_steps_are_non_gating(self):
        with self.assertRaises(SystemExit) as stop:
            self.run_main('teardown', False, logs={})
        self.assertNotEqual(stop.exception.code, 0)                                    # nothing to collect: the step fails, and continue-on-error keeps the job result


class JourneysInventoryRelease(unittest.TestCase):
    def test_a_journey_failure_keeps_each_site_status_the_layer_and_the_failures_readable_in_the_record(self):
        import small_vpn_journey as journey
        diagnostics = [{'step': 'Admin page', 'host': 'admin.example.org', 'candidates': [{'url': 'https://admin.example.org/admin-ui/', 'status': 404}]},
                       {'step': 'Pre-registration page', 'host': 'prereg.example.org', 'candidates': [{'url': 'https://prereg.example.org/pre-registration-ui/', 'status': 200}]},
                       {'step': 'Keycloak admin sign-in', 'host': 'iam.example.org', 'candidates': [{'url': 'https://iam.example.org/auth/admin/', 'status': 404}]}]
        record = journey.journey_record(REFERENCE, 'chain-1', 'example.org', {'prereg_page_loaded': True}, diagnostics,
                                        ['admin page answered 404 password=hunter2 x', 'Keycloak sign-in form not presented (404)'])
        statuses = {site['site']: [c['status'] for c in site['candidates']] for site in record['sites']}
        self.assertEqual(statuses, {'Admin page': [404], 'Pre-registration page': [200], 'keycloak_admin_console': [404]})
        self.assertEqual(record['assertions'], {'admin_page_loaded': False, 'prereg_page_loaded': True, 'keycloak_sign_in_form_presented': False, 'keycloak_admin_signed_in': False, 'keycloak_admin_api_read': False})
        self.assertIn('answered 404', record['failures'][0])
        self.assertNotIn('hunter2', json.dumps(record))                              # the journey's own text rule still removes a password
        self.assertIs(record['runtime_accepted'], False)

    def test_the_inventory_names_what_it_could_not_read_and_does_not_call_that_complete(self):
        import aws_inventory
        def aws(*args):
            if args[1] == 'describe-volumes':
                raise RuntimeError('AWS read failed: ec2 describe-volumes')
            return {'Reservations': [], 'SecurityGroups': [], 'KeyPairs': [], 'Addresses': [], 'NatGateways': []}
        result = aws_inventory.inventory(REFERENCE, ke.load(), aws)
        self.assertFalse(result['complete'])
        self.assertFalse(result['listing_complete'])
        self.assertEqual(result['errors'], ['volumes: AWS read failed: ec2 describe-volumes'])
        self.assertEqual(aws_inventory.inventory(REFERENCE, ke.load(), lambda *a: {'Reservations': [], 'Volumes': [], 'SecurityGroups': [], 'KeyPairs': [], 'Addresses': [], 'NatGateways': [], 'ResourceRecordSets': []})['complete'], True)

    def test_a_refused_release_says_the_phase_in_one_fixed_label(self):
        with self.assertRaises(SystemExit):
            with mock.patch.object(chain_abandon, 'run', side_effect=chain_abandon.AbandonFailure('stages_present')), contextlib.redirect_stderr(io.StringIO()) as err:
                try:
                    chain_abandon.main(['--environment', REFERENCE, '--chain-id', 'chain-1'])
                finally:
                    self.assertIn('stages_present', err.getvalue())


class BothProfiles(unittest.TestCase):
    """Classification of this session's fixes, tested on both profiles where the path is shared and recorded where an equivalent gap was looked for."""
    def nginx_names(self, rendered):
        return re.findall(r'(?m)^\s*server_name\s+([^;]+);', rendered)

    def test_main_iam_is_never_in_the_public_server_name_of_either_profiles_renderer(self):
        import profile_host
        import reference_host
        base = {'account': '999900001111', 'region': 'ap-south-1', 'instance_id': 'i-' + '1' * 17, 'private_ip': '10.30.1.20', 'kind': 'mosip',
                'node_ips': ['10.30.1.10'], 'control_ips': ['10.30.1.10']}
        rendered = {}
        for label, environment, renderer in (('rdi-reference', REFERENCE, reference_host), ('hackathon', 'hackathon-small', profile_host)):
            domain = ke.environment(environment)['domain']
            hosts = [name + '.' + domain for name in ('api', 'prereg', 'pmp', 'admin', 'iam')]
            rendered[label] = (domain, renderer.nginx_configuration(dict(base, environment=environment, domain=domain, public_hosts=hosts)))
            names = self.nginx_names(rendered[label][1])
            with self.subTest(label):
                internal = next(n for n in names if 'iam.' + domain in n)
                public = next(n for n in names if 'api.' + domain in n)
                self.assertIn('iam.' + domain, internal)
                self.assertNotIn('iam.' + domain, public)
        # Both renderers move admin to the internal server. It used to be a difference kept on purpose (the RDI renderer left admin as the manual flow had it), but the
        # deployed admin-ui release has no gateway override and its locked chart's own Gateway is selected by `ingressgateway-internal`, so a public-block admin answered an
        # empty 404 (chain 45256486141, journey on 24 Nov: both admin candidates 404 while prereg and iam were served).
        for label in ('hackathon', 'rdi-reference'):
            domain, text = rendered[label]
            with self.subTest(label):
                self.assertIn('admin.' + domain, next(n for n in self.nginx_names(text) if 'iam.' + domain in n))
                self.assertNotIn('admin.' + domain, next(n for n in self.nginx_names(text) if 'api.' + domain in n))
        # The PMP UI: internal in the RDI renderer (its deployed Gateway is bound to the internal ingress gateway, retained cluster diagnostics). The hackathon renderer is
        # NOT changed: the same placement exists there but nothing was observed for that environment.
        domain, text = rendered['rdi-reference']
        self.assertIn('pmp.' + domain, next(n for n in self.nginx_names(text) if 'iam.' + domain in n))
        self.assertNotIn('pmp.' + domain, next(n for n in self.nginx_names(text) if 'api.' + domain in n))
        domain, text = rendered['hackathon']
        self.assertIn('pmp.' + domain, next(n for n in self.nginx_names(text) if 'api.' + domain in n))

    def test_the_reference_profile_does_not_list_iam_as_a_public_host_while_the_selection_list_keeps_it_for_its_own_renderer(self):
        import hosts_review_runner
        self.assertNotIn('iam', hosts_review_runner.REFERENCE_PUBLIC_LABELS)
        self.assertIn('iam', hosts_review_runner.PUBLIC_LABELS)

    def test_the_diagnostics_switch_and_the_new_failure_steps_are_shared_by_both_profiles(self):
        profiles = {ke.environment(name)['profile'] for name in (REFERENCE, 'hackathon-small')}
        self.assertEqual(len(profiles), 2)                                            # the two profiles really differ
        for workflow in ('sandbox-kit-chain-capacity-apply.yml', 'sandbox-kit-chain-cluster-verify.yml', 'sandbox-kit-chain-cluster-apply.yml'):
            text = (WORKFLOWS / workflow).read_text()
            self.assertNotIn('rdi-reference', text.split('Print masked')[-1][:400], workflow)    # no profile condition on the evidence steps


if __name__ == '__main__':
    unittest.main()
