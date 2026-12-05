"""The chain evidence record, exercised offline on representative selection and reference chains, including failures."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(KIT / 'scripts/operations'), str(KIT / 'scripts/implementation')]
import chain_evidence as ce
import chain_execution_record as cer
import diag_safety as ds

ENV, CHAIN, GEN = 'hackathon-small', 'chain-777000111', 'gen-abc123def4567890'
RUN = 777000111
COMMIT = 'e' * 40
SECRET = 'Hunter2Hunter2-live-password'
D = lambda c: c * 64


def node(result, **outputs):
    return {'result': result, 'outputs': outputs}


def selection_needs(mosip='clean'):
    """A hackathon-small chain: capacity, hosts, platform, MOSIP (clean or failing once), verify, journey, teardown."""
    n = {'start': node('success', chain_id=CHAIN),
         'capacity_review': node('success', attempt='1', review_sha256=D('1'), bundle_sha256=D('2')),
         'capacity_plan': node('success', review_sha256=D('1'), plan_sha256=D('3')), 'capacity_apply': node('success'),
         'hosts_review': node('success', attempt='1', review_sha256=D('4'), bundle_sha256=D('5')), 'hosts_deploy': node('success'),
         'hosts_inspect': node('success'), 'net_diag_hosts': node('skipped'),
         'platform_review': node('success', attempt='1', review_sha256=D('6'), bundle_sha256=D('7')),
         'platform_plan': node('success', plan_sha256=D('8')), 'platform_apply': node('success'), 'net_diag_platform': node('skipped'),
         'mosip_review': node('success', attempt='1', review_sha256=D('a'), bundle_sha256=D('b')), 'mosip_plan': node('success', plan_sha256=D('c')),
         'mosip_apply': node('success'), 'net_diag_mosip': node('skipped'), 'mosip_final': node('success', recovery_passes='0'),
         'verify': node('success'), 'vpn_journey': node('success'),
         'teardown_review': node('success', attempt='1', review_sha256=D('d'), bundle_sha256=D('e')), 'teardown_plan': node('success', plan_sha256=D('f')),
         'teardown_apply': node('success'), 'inventory': node('success'), 'abandon': node('success')}
    for suffix in ('_r1', '_r2', '_r3', '_r4'):
        for stem in ('mosip_review', 'mosip_plan', 'mosip_apply'):
            n[stem + suffix] = node('skipped')
    if mosip == 'fails_once':
        n['mosip_apply'] = node('failure')
        n['net_diag_mosip'] = node('success')
        n['mosip_review_r1'] = node('success', attempt='2', review_sha256=D('9'), bundle_sha256=D('7'))
        n['mosip_plan_r1'] = node('success', plan_sha256=D('0'))
        n['mosip_apply_r1'] = node('success')
        n['mosip_final'] = node('success', recovery_passes='1')
    return n


def reference_needs():
    n = selection_needs()
    n.update({'obs_review': node('success', attempt='1', review_sha256=D('1'), bundle_sha256=D('2')), 'obs_plan': node('success', plan_sha256=D('3')),
              'obs_apply': node('success'), 'ranch_review': node('success', attempt='1', review_sha256=D('4'), bundle_sha256=D('5')),
              'ranch_plan': node('success', plan_sha256=D('6')), 'ranch_apply': node('success')})
    return n


def setUpModule():
    # These tests call the script's `main`, which configures the process-wide masking switch from the lab configuration (allow_sensitive_debug_logs: true). They
    # assume the protected default, so the switch is held there for this module and nothing leaks into the tests that follow.
    import unittest.mock
    import credential_redaction
    patcher = unittest.mock.patch.object(credential_redaction, 'configure_or_protected', return_value=False)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)
    credential_redaction.set_sensitive_debug(False)


class Src(ce.Sources):
    def __init__(self, needs, fail=(), objects=(), claims=(), ownership=None, tls=None, inventory=None, signature=None, head_unknown=(), guard_present=False):
        self.fail, self.objects, self.claims_present = set(fail), list(objects), set(claims)
        self.head_unknown, self.guard_present = set(head_unknown), guard_present
        self._ownership, self._tls, self._inventory, self.signature = ownership, tls, inventory, signature
        self.needs = needs

    def _maybe(self, name):
        if name in self.fail:
            raise RuntimeError('%s failed with password=%s' % (name, SECRET))     # a message that would leak if it were copied

    def jobs(self):
        self._maybe('jobs')
        rows = []
        for i, (name, value) in enumerate(sorted(self.needs.items())):
            steps = []
            if value['result'] == 'failure':
                steps = [{'name': 'Set up job', 'conclusion': 'success'}, {'name': 'Initialize the backends and run the guarded stage', 'conclusion': 'failure'}]
            rows.append({'id': 5000 + i, 'name': name + ' / apply', 'started_at': '2026-11-21T10:00:00Z', 'completed_at': '2026-11-21T10:12:30Z', 'steps': steps})
        return rows

    def state(self):
        self._maybe('state')
        return {'deployment_generation': GEN, 'stages': {'capacity': [['planned', 'authorized', 'applying', 'applied']],
                                                         'mosip': [['planned', 'authorized', 'applying', 'failed'], ['planned', 'authorized', 'applying', 'applied']],
                                                         'teardown': [['planned', 'authorized', 'applying', 'applied', 'verified']]}}

    def ownership(self):
        self._maybe('ownership')
        return self._ownership

    def read_json(self, key):
        if key.endswith('plan-evidence.json'):
            self._maybe('plan_evidence')
            return {'counts': {'create': 4, 'update': 0, 'delete': 0, 'no-op': 9}, 'recovery_plan_gate': 'passed' if '/mosip/' in key and not key.endswith('/1/plan-evidence.json') else 'not_applicable'}
        self._maybe('signature')
        return {'signature': self.signature or D('5'), 'lines': ['Error: ' + SECRET]}

    def list_prefix(self, prefix):
        self._maybe('list')
        if 'generated-secrets' in prefix:
            return [prefix + 'keycloak_admin_password', prefix + 'postgres_password']
        if '/cache/' in prefix:
            return ['environments/%s/cache/masterdata-contract/%s.json' % (ENV, D('c'))]
        return self.objects

    def head(self, key, bucket=None):
        self._maybe('head')
        if key in self.head_unknown or any(key.endswith(u) for u in self.head_unknown):
            return None
        if key.endswith('.lock'):
            return self.guard_present
        return any(key.endswith(i + '.json') for i in self.claims_present)

    def tls(self):
        self._maybe('tls')
        return self._tls or {'main': {'cert_sha256': D('9'), 'not_after': '2027-02-01T00:00:00Z', 'days_left': 70}}

    def inventory(self):
        self._maybe('inventory')
        return self._inventory or {'observed': True, 'environment': ENV, 'listing_complete': True, 'errors': [], 'owned_count': 0,
                                   'binding': {'chain_id': CHAIN, 'run_id': str(RUN)}, 'observed_at': '2026-11-21T13:00:00Z'}


CONTEXT = {'environment': ENV, 'chain_id': CHAIN, 'profile': 'hackathon', 'commit': COMMIT, 'run_id': RUN, 'run_attempt': 1,
           'repository': 'org/kit', 'diagnostic': 'mosip-failure'}


def claim_for(stage, action, attempt):
    return cer.claim_key({'authorization_id': CHAIN, 'environment': ENV, 'generation': GEN, 'stage': stage, 'action': action, 'attempt': attempt})


class Record(unittest.TestCase):
    def test_every_stage_carries_the_ids_times_digests_and_a_result(self):
        doc = ce.build(CONTEXT, selection_needs(), Src(selection_needs(), claims=[claim_for('capacity', 'deploy', 1)]))
        self.assertEqual((doc['environment'], doc['profile'], doc['chain_id'], doc['deployment_generation'], doc['commit']), (ENV, 'hackathon', CHAIN, GEN, COMMIT))
        self.assertEqual((doc['run']['id'], doc['run']['attempt']), (RUN, 1))
        rows = {r['job']: r for r in doc['stages']}
        cap = rows['capacity_apply']
        self.assertEqual((cap['stage'], cap['action'], cap['attempt'], cap['result'], cap['failure_phase']), ('capacity', 'deploy', 1, 'success', 'none'))
        self.assertEqual((cap['started_at'], cap['ended_at'], cap['duration_s']), ('2026-11-21T10:00:00Z', '2026-11-21T10:12:30Z', 750))
        self.assertTrue(cap['job_id'])
        self.assertEqual(cap['digests'], {'bundle_sha256': D('2'), 'review_sha256': D('1')})        # from the pass's review job
        self.assertEqual(cap['claim'], [{'action': 'deploy', 'id': claim_for('capacity', 'deploy', 1)}])
        self.assertEqual(cap['attempt_transitions'], ['planned', 'authorized', 'applying', 'applied'])
        self.assertTrue(cap['evidence_prefix'].startswith('environments/%s/chains/%s/capacity/' % (ENV, CHAIN)))

    def test_a_failed_job_gets_a_fixed_failure_phase_label(self):
        needs = selection_needs('fails_once')
        doc = ce.build(CONTEXT, needs, Src(needs))
        failed = [r for r in doc['stages'] if r['result'] == 'failure']
        self.assertEqual([(r['job'], r['failure_phase']) for r in failed], [('mosip_apply', 'guarded_stage')])
        for step, label in (('Obtain scoped AWS credentials', 'aws_credentials'), ('Connect the private cluster network', 'network_connect'),
                            ('Build the review from stored inputs', 'review_build'), ('Record the attempt as applied', 'record_applied'), ('Something unheard of', 'unclassified')):
            self.assertEqual(ce.failure_phase([{'name': step, 'conclusion': 'failure'}]), label)
        self.assertEqual(ce.failure_phase([{'name': 'x', 'conclusion': 'success'}]), 'none')
        self.assertEqual(ce.failure_phase([], 'failure'), 'unlocated')
        self.assertEqual(ce.failure_phase([{'name': 'Plan', 'conclusion': 'cancelled'}]), 'plan')

    def test_skipped_diagnostics_and_passes_say_why(self):
        needs = selection_needs()
        doc = ce.build(CONTEXT, needs, Src(needs))
        rows = {r['job']: r for r in doc['stages']}
        self.assertEqual(rows['net_diag_hosts']['skipped_because'], 'diagnostic_mode_not_network')
        self.assertEqual(rows['net_diag_mosip']['skipped_because'], 'diagnostic_mode_not_mosip_failure_or_apply_did_not_fail')
        self.assertEqual(rows['mosip_apply_r1']['skipped_because'], 'earlier_pass_succeeded')
        none = {r['job']: r for r in ce.build(dict(CONTEXT, diagnostic='none'), needs, Src(needs))['stages']}
        self.assertEqual(none['net_diag_mosip']['skipped_because'], 'diagnostic_mode_not_mosip_failure')

    def test_recovery_records_each_pass_its_signature_and_why_the_next_ran(self):
        needs = selection_needs('fails_once')
        doc = ce.build(CONTEXT, needs, Src(needs, signature=D('5')))
        first, second = doc['recovery']['passes'][:2]
        self.assertEqual((first['pass'], first['apply'], first['normalized_failure_signature']), (0, 'failure', D('5')))
        self.assertEqual(first['next'], 'recovery pass 1 ran')
        self.assertEqual((second['apply'], second['next']), ('success', 'none: this pass succeeded'))
        self.assertEqual((doc['recovery']['used'], doc['recovery']['final']), (1, '1'))

    def test_a_repeated_signature_is_called_out_and_the_last_pass_says_the_cap_was_reached(self):
        needs = selection_needs()
        for suffix, n in (('', 0), ('_r1', 1), ('_r2', 2), ('_r3', 3), ('_r4', 4)):
            needs['mosip_review' + suffix] = node('success', attempt=str(n + 1), review_sha256=D('9'), bundle_sha256=D('7'))
            needs['mosip_plan' + suffix] = node('success', plan_sha256=D('0'))
            needs['mosip_apply' + suffix] = node('failure')
        needs['mosip_final'] = node('skipped')
        doc = ce.build(CONTEXT, needs, Src(needs, signature=D('5')))
        passes = doc['recovery']['passes']
        self.assertEqual(len(passes), 5)
        self.assertIn('the failure signature did not change', passes[0]['next'])
        self.assertIn('maximum of four recovery passes', passes[4]['next'])

    def test_teardown_survivor_audit_inventory_and_release_are_reported(self):
        needs = selection_needs()
        doc = ce.build(CONTEXT, needs, Src(needs, ownership={'status': 'released', 'chain_id': CHAIN}))
        self.assertEqual(doc['teardown'], {'review_sha256': D('d'), 'plan_sha256': D('f'), 'review': 'success', 'plan': 'success', 'apply': 'success',
                                           'survivor_audit': 'passed', 'attempt_transitions': ['planned', 'authorized', 'applying', 'applied', 'verified'],
                                           'plan_action_counts': {'create': 4, 'update': 0, 'delete': 0, 'no-op': 9}})
        self.assertEqual((doc['inventory']['listing_complete'], doc['inventory']['owned_count'], doc['inventory']['binding']['chain_id']), (True, 0, CHAIN))
        self.assertEqual((doc['release']['ownership_status'], doc['release']['ownership_chain']), ('released', CHAIN))
        held = ce.build(CONTEXT, needs, Src(needs, ownership={'chain_id': CHAIN}, guard_present=True))
        self.assertEqual((held['release']['ownership_status'], held['release']['guard_state']), ('held', 'present'))
        gone = ce.build(CONTEXT, needs, Src(needs, ownership=None))
        self.assertEqual((gone['release']['ownership_status'], gone['release']['guard_state']), ('absent', 'absent'))

    def test_plan_action_counts_and_the_recovery_gate_decision_are_recorded_without_plan_content(self):
        needs = selection_needs('fails_once')
        rows = {r['job']: r for r in ce.build(CONTEXT, needs, Src(needs))['stages']}
        self.assertEqual(rows['capacity_plan']['plan_action_counts'], {'create': 4, 'update': 0, 'delete': 0, 'no-op': 9})
        self.assertEqual(rows['mosip_plan']['recovery_plan_gate'], 'not_applicable')
        self.assertEqual(rows['mosip_plan_r1']['recovery_plan_gate'], 'passed')
        for row in rows.values():
            self.assertNotIn('resource_changes', json.dumps(row))

    def test_the_first_failure_is_paired_with_the_last_healthy_stage_before_it(self):
        needs = selection_needs('fails_once')
        src = Src(needs)
        times = {'capacity_apply': ('2026-11-21T09:00:00Z', '2026-11-21T09:10:00Z'), 'hosts_deploy': ('2026-11-21T09:20:00Z', '2026-11-21T09:40:00Z'),
                 'platform_apply': ('2026-11-21T09:50:00Z', '2026-11-21T10:30:00Z'), 'mosip_apply': ('2026-11-21T10:40:00Z', '2026-11-21T11:10:00Z')}
        original = src.jobs
        def jobs():
            rows = original()
            for row in rows:
                stem = row['name'].split(' / ')[0]
                row['started_at'], row['completed_at'] = times.get(stem, ('2026-11-21T12:00:00Z', '2026-11-21T12:05:00Z'))
            return rows
        src.jobs = jobs
        doc = ce.build(CONTEXT, needs, src)
        self.assertEqual(doc['first_failure']['job'], 'mosip_apply')
        self.assertEqual(doc['last_healthy_before']['job'], 'platform_apply')
        self.assertEqual(doc['last_healthy_before']['ended_at'], '2026-11-21T10:30:00Z')
        clean = ce.build(CONTEXT, selection_needs(), Src(selection_needs()))
        self.assertEqual((clean['first_failure'], clean['last_healthy_before']), (None, None))

    def test_bindings_name_the_inputs_and_their_source_without_a_value(self):
        needs = selection_needs()
        doc = ce.build(CONTEXT, needs, Src(needs))
        b = doc['bindings']
        self.assertEqual((b['generation'], b['credentials']['count'], b['credentials']['present']), (GEN, 2, ['keycloak_admin_password', 'postgres_password']))
        self.assertIn('generation-scoped', b['credentials']['source'])
        self.assertEqual(b['tls']['main']['cert_sha256'], D('9'))
        self.assertEqual(b['cache']['digest_named'], [D('c')])
        self.assertNotIn(SECRET, json.dumps(doc))


def api_job(name, conclusion='success', job_id=1, steps=None, start='2026-11-21T10:00:00Z', end='2026-11-21T10:10:00Z'):
    return {'id': job_id, 'name': name, 'status': 'completed', 'conclusion': conclusion, 'started_at': start, 'completed_at': end, 'runner_name': 'GitHub Actions 7',
            'steps': steps if steps is not None else [{'name': 'Set up job', 'conclusion': 'success', 'number': 1}, {'name': 'Complete job', 'conclusion': 'success', 'number': 9}]}


def failing(step):
    return [{'name': 'Set up job', 'conclusion': 'success', 'number': 1}, {'name': step, 'conclusion': 'failure', 'number': 5}, {'name': 'Complete job', 'conclusion': 'success', 'number': 9}]


class JobsApi(unittest.TestCase):
    """Reusable-workflow jobs as GitHub names them: `<caller> / <called>`, nested as `<caller> / <middle> / <inner>`, several per caller."""
    def build(self, jobs, needs=None):
        needs = needs or selection_needs()
        src = Src(needs)
        src.jobs = lambda: jobs
        return {r['job']: r for r in ce.build(CONTEXT, needs, src)['stages']}

    def test_nested_cache_is_attributed_as_its_own_stage(self):
        rows = self.build([api_job('start / preflight / preflight', 'success', 1),
                           api_job('start / artifact_prepare / cache', 'success', 2),
                           api_job('start / credentials', 'success', 3)])
        row = rows['artifact_prepare']
        self.assertEqual((row['stage'], row['action'], row['result'], row['job_ids']),
                         ('capacity', 'artifact-prepare', 'success', [2]))

    def test_nested_cache_failure_gets_its_own_failure_phase(self):
        rows = self.build([api_job('start / artifact_prepare / cache', 'failure', 7,
                                   failing('Populate or verify the locked artifact cache'))])
        row = rows['artifact_prepare']
        self.assertEqual((row['result'], row['failure_phase'], row['job_ids']), ('failure', 'artifact_cache', [7]))

    def test_historical_top_level_cache_record_takes_precedence(self):
        needs = selection_needs()
        needs['artifact_prepare'] = node('failure')
        rows = self.build([api_job('start / artifact_prepare / cache', 'success', 8),
                           api_job('artifact_prepare / cache', 'failure', 9,
                                   failing('Populate or verify the locked artifact cache'))], needs)
        self.assertEqual((rows['artifact_prepare']['result'], rows['artifact_prepare']['job_ids']), ('failure', [9]))

    def test_unrelated_nested_names_do_not_create_cache_evidence(self):
        rows = self.build([api_job('start / artifact_prepare_other / cache', 'success', 4)])
        self.assertNotIn('artifact_prepare', rows)

    def test_every_job_of_a_reusable_workflow_is_kept_not_just_the_first(self):
        needs = selection_needs()
        needs['platform_review'] = node('failure', attempt='1', review_sha256=D('6'), bundle_sha256=D('7'))
        rows = self.build([api_job('platform_review / review', 'success', 11, start='2026-11-21T10:00:00Z', end='2026-11-21T10:05:00Z'),
                           api_job('platform_review / bundle', 'failure', 12, failing('Build the review from stored inputs'), start='2026-11-21T10:01:00Z', end='2026-11-21T10:09:00Z')], needs)
        row = rows['platform_review']
        self.assertEqual((row['jobs_in_group'], row['job_ids']), (2, [11, 12]))
        self.assertEqual((row['failure_phase'], row['attribution']), ('review_build', 'single'))
        self.assertEqual(row['failed_jobs'], [{'job_id': 12, 'name': 'platform_review / bundle', 'phase': 'review_build', 'conclusion': 'failure'}])
        self.assertEqual((row['started_at'], row['ended_at'], row['duration_s']), ('2026-11-21T10:00:00Z', '2026-11-21T10:09:00Z', 540))

    def test_a_nested_reusable_workflow_is_attributed_to_the_orchestrator_job_that_called_it(self):
        needs = selection_needs()
        needs['hosts_deploy'] = node('failure')
        rows = self.build([api_job('hosts_deploy / bootstrap / inner', 'failure', 21, failing('Initialize the backends and run the guarded stage')),
                           api_job('hosts_deploy / bootstrap', 'failure', 22, failing('Run reusable workflow'))], needs)
        row = rows['hosts_deploy']
        self.assertEqual(row['jobs_in_group'], 2)
        self.assertEqual(row['failure_phase'], 'ambiguous')                  # two different phases across the nested jobs: listed, not guessed
        self.assertEqual(row['attribution'], 'several_failed_jobs_with_different_phases')
        self.assertEqual({f['job_id'] for f in row['failed_jobs']}, {21, 22})

    def test_several_failed_jobs_with_the_same_phase_are_attributed_and_all_are_listed(self):
        needs = selection_needs()
        needs['mosip_apply'] = node('failure')
        rows = self.build([api_job('mosip_apply / apply', 'failure', 31, failing('Initialize the backends and run the guarded stage')),
                           api_job('mosip_apply / apply (retry)', 'failure', 32, failing('Initialize the backends and run the guarded stage'))], needs)
        row = rows['mosip_apply']
        self.assertEqual((row['failure_phase'], row['attribution'], len(row['failed_jobs'])), ('guarded_stage', 'same_phase_in_several_jobs', 2))

    def test_a_caller_name_that_is_a_prefix_of_another_does_not_collect_its_jobs(self):
        needs = selection_needs('fails_once')
        rows = self.build([api_job('mosip_apply / apply', 'failure', 41, failing('Initialize the backends and run the guarded stage')),
                           api_job('mosip_apply_r1 / apply', 'success', 42)], needs)
        self.assertEqual((rows['mosip_apply']['job_ids'], rows['mosip_apply']['failure_phase']), ([41], 'guarded_stage'))
        self.assertEqual((rows['mosip_apply_r1']['job_ids'], rows['mosip_apply_r1']['failure_phase']), ([42], 'none'))

    def test_a_failed_result_with_no_failed_job_in_the_api_is_unlocated_not_guessed(self):
        needs = selection_needs()
        needs['platform_apply'] = node('failure')
        rows = self.build([api_job('platform_apply / apply', 'success', 51)], needs)
        self.assertEqual((rows['platform_apply']['failure_phase'], rows['platform_apply']['attribution']), ('unlocated', 'no_failed_job_in_the_api'))
        gone = self.build([], needs)
        self.assertEqual((gone['platform_apply']['failure_phase'], gone['platform_apply']['job_ids'], gone['platform_apply']['jobs_in_group']), ('unlocated', [], 0))

    def test_a_cancelled_job_without_a_failed_step_is_unlocated_and_a_failed_step_in_a_successful_job_does_not_fail_the_stage(self):
        needs = selection_needs()
        needs['platform_apply'] = node('cancelled')
        needs['hosts_deploy'] = node('success')
        rows = self.build([api_job('platform_apply / apply', 'cancelled', 61, [{'name': 'Set up job', 'conclusion': 'success'}, {'name': 'Plan', 'conclusion': None}]),
                           api_job('hosts_deploy / bootstrap', 'success', 62, failing('Print the bounded run log on failure'))], needs)
        self.assertEqual(rows['platform_apply']['failure_phase'], 'unlocated')
        self.assertEqual((rows['hosts_deploy']['failure_phase'], rows['hosts_deploy']['attribution']), ('none', 'not_applicable'))
        self.assertEqual(len(rows['hosts_deploy']['failed_jobs']), 1)             # still visible, but not attributed as the stage's failure

    def test_non_stage_jobs_in_the_run_are_ignored_without_disturbing_the_stages(self):
        rows = self.build([api_job('start / authorize', 'success', 1), api_job('start / preflight / preflight', 'success', 2), api_job('chain_evidence', 'success', 3),
                           api_job('capacity_apply / apply', 'success', 4)])
        self.assertEqual(rows['capacity_apply']['job_ids'], [4])
        self.assertNotIn('start', rows)

    def test_public_entry_failure_and_cleanup_are_recorded(self):
        needs = selection_needs()
        needs['public_entry_public_probe'] = node('failure')
        needs['public_entry_probe_cleanup'] = node('success')
        rows = self.build([api_job('public_entry_public_probe', 'failure', 81, failing('Probe the public entry')),
                           api_job('public_entry_probe_cleanup / chain', 'success', 82)], needs)
        self.assertEqual((rows['public_entry_public_probe']['stage'], rows['public_entry_public_probe']['result'],
                          rows['public_entry_public_probe']['job_ids']), ('public-entry', 'failure', [81]))
        self.assertEqual((rows['public_entry_probe_cleanup']['action'], rows['public_entry_probe_cleanup']['result']),
                         ('cleanup', 'success'))


LOWER = 'hunterhunterhunterhunterhunterhunterhunterhunter2secretvalue'


class Ordering(unittest.TestCase):
    def row(self, job, result, start, end, **extra):
        return dict({'job': job, 'stage': 's', 'action': 'a', 'attempt': 1, 'result': result, 'started_at': start, 'ended_at': end,
                     'failure_phase': 'guarded_stage' if result == 'failure' else 'none'}, **extra)

    def test_a_clear_order_uses_the_completion_of_the_failure_and_the_last_job_that_finished_before_it_began(self):
        got = ce.first_failure([self.row('capacity_apply', 'success', '2026-11-21T09:00:00Z', '2026-11-21T09:10:00Z'),
                                self.row('hosts_deploy', 'success', '2026-11-21T09:20:00Z', '2026-11-21T09:40:00Z'),
                                self.row('platform_apply', 'failure', '2026-11-21T09:50:00Z', '2026-11-21T10:30:00Z'),
                                self.row('teardown_apply', 'success', '2026-11-21T11:00:00Z', '2026-11-21T11:10:00Z')])
        self.assertEqual((got['ordering'], got['ordering_reasons']), ('clear', []))
        self.assertEqual((got['first_failure']['job'], got['last_healthy_before']['job']), ('platform_apply', 'hosts_deploy'))

    def test_the_first_failure_is_the_earliest_completion_not_the_earliest_start(self):
        got = ce.first_failure([self.row('slow', 'failure', '2026-11-21T09:00:00Z', '2026-11-21T10:00:00Z'),
                                self.row('quick', 'failure', '2026-11-21T09:30:00Z', '2026-11-21T09:40:00Z')])
        self.assertEqual(got['first_failure']['job'], 'quick')                       # it finished failing first even though it started later
        self.assertEqual(got['ordering'], 'ambiguous')                               # and the runs overlap, so that order is not a causal claim
        self.assertTrue(any('overlap' in r for r in got['ordering_reasons']))

    def test_a_successful_job_that_overlaps_the_failure_is_concurrent_and_makes_the_order_ambiguous(self):
        got = ce.first_failure([self.row('platform_apply', 'failure', '2026-11-21T09:50:00Z', '2026-11-21T10:30:00Z'),
                                self.row('net_diag_platform', 'success', '2026-11-21T10:00:00Z', '2026-11-21T10:20:00Z'),
                                self.row('hosts_deploy', 'success', '2026-11-21T09:00:00Z', '2026-11-21T09:40:00Z')])
        self.assertEqual(got['ordering'], 'ambiguous')
        self.assertEqual(got['concurrent_with_first_failure'], ['net_diag_platform'])
        self.assertEqual(got['last_healthy_before']['job'], 'hosts_deploy')           # still named, with the ambiguity stated beside it

    def test_a_failed_read_only_diagnostic_is_never_named_the_first_failure_while_a_stage_failed(self):
        got = ce.first_failure([self.row('vpn_journey', 'failure', '2026-11-21T09:50:00Z', '2026-11-21T10:00:00Z'),
                                self.row('routing_diag', 'failure', '2026-11-21T10:00:30Z', '2026-11-21T10:05:00Z')])
        self.assertEqual(got['first_failure']['job'], 'vpn_journey')
        only = ce.first_failure([self.row('routing_diag', 'failure', '2026-11-21T10:00:30Z', '2026-11-21T10:05:00Z')])
        self.assertEqual(only['first_failure']['job'], 'routing_diag')                # nothing else failed, so it is still reported

    def test_the_routing_job_maps_to_the_journey_stage_with_its_own_skip_reason(self):
        self.assertEqual(ce.JOBS['routing_diag'], ('vpn-journey', 'net-diagnostics'))
        self.assertEqual(ce.skip_reason('routing_diag', {}, {}), 'journey_and_verify_did_not_fail')

    def test_missing_or_incomplete_timestamps_are_ambiguous_never_guessed(self):
        for name, rows in {
            'failed job without completion': [self.row('a', 'success', '2026-11-21T09:00:00Z', '2026-11-21T09:10:00Z'), self.row('b', 'failure', '2026-11-21T09:20:00Z', None)],
            'success without timestamps': [self.row('a', 'success', None, None), self.row('b', 'failure', '2026-11-21T09:20:00Z', '2026-11-21T09:30:00Z')],
            'failed job without start': [self.row('a', 'success', '2026-11-21T09:00:00Z', '2026-11-21T09:10:00Z'), self.row('b', 'failure', None, '2026-11-21T09:30:00Z')],
            'same completion second': [self.row('a', 'failure', '2026-11-21T09:00:00Z', '2026-11-21T09:30:00Z'), self.row('b', 'failure', '2026-11-21T09:10:00Z', '2026-11-21T09:30:00Z')],
        }.items():
            got = ce.first_failure(rows)
            with self.subTest(name):
                self.assertEqual(got['ordering'], 'ambiguous')
                self.assertTrue(got['ordering_reasons'])

    def test_no_failure_is_clear_and_a_cancelled_job_counts_as_a_failure(self):
        self.assertEqual(ce.first_failure([self.row('a', 'success', '2026-11-21T09:00:00Z', '2026-11-21T09:10:00Z')])['first_failure'], None)
        got = ce.first_failure([self.row('a', 'cancelled', '2026-11-21T09:00:00Z', '2026-11-21T09:10:00Z')])
        self.assertEqual(got['first_failure']['job'], 'a')

    def test_the_document_and_the_summary_carry_the_ordering_state(self):
        needs = selection_needs('fails_once')
        src = Src(needs)
        original = src.jobs
        def jobs():
            rows = original()
            for row in rows:
                row['started_at'], row['completed_at'] = '2026-11-21T10:00:00Z', '2026-11-21T10:30:00Z'      # everything overlaps
            return rows
        src.jobs = jobs
        doc = ce.build(CONTEXT, needs, src)
        self.assertEqual(doc['ordering'], 'ambiguous')
        self.assertIn('ordering ambiguous', '\n'.join(ce.summary_lines(doc)))


class PublicFields(unittest.TestCase):
    def hostile(self):
        needs = selection_needs('fails_once')
        needs['capacity_apply']['result'] = LOWER                              # an unknown lowercase string in every dynamic position
        needs['capacity_review']['outputs']['attempt'] = LOWER
        needs['capacity_plan']['outputs']['plan_sha256'] = LOWER
        needs['mosip_final']['outputs']['recovery_passes'] = LOWER
        needs['teardown_apply']['result'] = LOWER
        src = Src(needs, ownership={'status': LOWER, 'chain_id': LOWER})
        doc = ce.build(CONTEXT, needs, src)
        doc['profile'] = LOWER
        doc['stages'][0]['failure_phase'] = LOWER
        doc['stages'][0]['skipped_because'] = LOWER
        doc['stages'][1]['job_id'] = LOWER
        doc['recovery']['passes'][0]['normalized_failure_signature'] = LOWER
        doc['teardown']['survivor_audit'] = LOWER
        doc['release']['guard_state'] = LOWER
        doc['inventory'] = {'observed': LOWER, 'listing_complete': LOWER, 'errors': [LOWER], 'owned_count': LOWER}
        doc['bindings']['credentials']['count'] = LOWER
        doc['diagnostics']['skipped_or_failed'] = [LOWER, 'Has Space=secret']
        doc['deployment_generation'] = LOWER
        doc['chain_id'] = LOWER
        return doc

    def test_an_unknown_lowercase_secret_shaped_string_never_reaches_the_public_summary(self):
        text = ds.public_lines(ce.summary_lines(self.hostile()))
        self.assertNotIn(LOWER, text)
        self.assertNotIn('hunter', text)
        self.assertNotIn('Has Space', text)
        self.assertNotIn('guard_check', ds.public_lines(['x']))
        self.assertIn('?', text)                                              # replaced by the visible placeholder, not silently dropped
        self.assertNotIn('chain-', ds.public_lines(['x']))                    # (the helper adds nothing of its own)

    def test_free_text_fields_are_not_public_fields_at_all(self):
        needs = selection_needs('fails_once')
        doc = ce.build(CONTEXT, needs, Src(needs))
        doc['stages'][0]['note'] = LOWER
        doc['stages'][0]['failed_jobs'] = [{'name': LOWER, 'phase': 'guarded_stage'}]
        doc['recovery']['passes'][0]['next'] = LOWER
        doc['inventory']['errors'] = [LOWER, LOWER]
        self.assertNotIn(LOWER, ds.public_lines(ce.summary_lines(doc)))
        self.assertIn(LOWER, json.dumps(doc))                                 # still in the protected record, where it belongs: see the limits in the docstring

    def test_the_real_values_still_print_when_they_have_the_right_shape(self):
        needs = selection_needs('fails_once')
        doc = ce.build(CONTEXT, needs, Src(needs, ownership={'status': 'released', 'chain_id': CHAIN}))
        text = '\n'.join(ce.summary_lines(doc))
        for expected in (ENV, CHAIN, GEN, COMMIT[:12], 'capacity deploy 1 success none', D('1')[:12], 'ownership released guard absent', 'survivor audit passed'):
            self.assertIn(expected, text)
        self.assertNotIn('?', text.replace('?? ', ''))                        # nothing legitimate was replaced


class LiveValues(unittest.TestCase):
    class WithLive(Src):
        def live_values(self):
            self._maybe('live')
            return [LOWER, 'short']

    def test_known_live_values_are_masked_in_the_stored_detail_and_the_public_text_but_are_not_in_the_document(self):
        needs = selection_needs('fails_once')
        doc, live = ce.build_with_live(CONTEXT, needs, self.WithLive(needs))
        self.assertEqual(live, [LOWER, 'short'])
        self.assertNotIn('_live_values', doc)
        self.assertNotIn(LOWER, json.dumps(doc))
        doc['stages'][0]['note'] = 'echoed %s here' % LOWER
        calls = []
        store = mock.Mock(client=mock.Mock(put_object=lambda **kw: calls.append(kw)), bucket='b', account_id='111122223333', kms_key_arn='arn:kms')
        ce.store_detail(doc, store, ENV, CHAIN, RUN, live)
        self.assertNotIn(LOWER.encode(), calls[0]['Body'])
        self.assertIn(b'<live value>', calls[0]['Body'])
        self.assertEqual(ds.public_lines(['x %s y' % LOWER], live_values=live), 'x <live value> y')

    def test_when_the_live_values_cannot_be_read_the_collection_says_masking_was_pattern_only(self):
        needs = selection_needs()
        doc, live = ce.build_with_live(CONTEXT, needs, self.WithLive(needs, fail=['live']))
        self.assertEqual(live, [])
        self.assertFalse(doc['diagnostics']['collection_complete'])
        self.assertIn('live_value_masking:could_not_run', doc['diagnostics']['skipped_or_failed'])

    def test_the_real_source_reads_every_generated_secret_leaf_and_never_returns_a_short_one(self):
        store = mock.Mock(bucket='b', account_id='111122223333')
        src = ce.AwsSources(store, ENV, CHAIN, RUN, 'org/kit', {})
        src.state = lambda: {'deployment_generation': GEN}
        prefix = 'environments/%s/generations/%s/generated-secrets/' % (ENV, GEN)
        src.list_prefix = lambda p: [prefix + 'bundle', prefix + 'plain']
        src._get = lambda key: {prefix + 'bundle': json.dumps({'db': {'password': LOWER, 'n': 1}, 'list': ['abcdef1234', 'abc']}).encode(), prefix + 'plain': b'  plainsecretvalue \n'}[key]
        values = src.live_values()
        for expected in (LOWER, 'abcdef1234', 'plainsecretvalue'):
            self.assertIn(expected, values)
        self.assertNotIn('abc', values)


class Unknowns(unittest.TestCase):
    def test_an_unreadable_guard_is_unknown_never_absent_and_the_collection_is_marked_failed(self):
        needs = selection_needs()
        doc = ce.build(CONTEXT, needs, Src(needs, head_unknown=['.lock'], ownership={'status': 'released'}))
        self.assertEqual(doc['release']['guard_state'], 'unknown')
        self.assertFalse(doc['diagnostics']['collection_complete'])
        self.assertIn('guard_check:could_not_run', doc['diagnostics']['skipped_or_failed'])
        self.assertIn('collection INCOMPLETE', '\n'.join(ce.summary_lines(doc)))

    def test_an_unreadable_claim_is_unknown_not_missing(self):
        needs = selection_needs()
        key = claim_for('capacity', 'deploy', 1)
        doc = ce.build(CONTEXT, needs, Src(needs, claims=[key], head_unknown=[claim_for('capacity', 'recover', 1) + '.json']))
        row = next(r for r in doc['stages'] if r['job'] == 'capacity_apply')
        self.assertEqual(row['claim'], [{'action': 'deploy', 'id': key}])
        self.assertEqual(row['claim_unknown'], ['recover'])                      # not listed as missing: it could not be read
        self.assertFalse(doc['diagnostics']['collection_complete'])

    def test_a_confirmed_absent_claim_and_guard_leave_the_collection_complete(self):
        needs = selection_needs()
        doc = ce.build(CONTEXT, needs, Src(needs, ownership={'status': 'released'}))
        self.assertEqual(doc['release']['guard_state'], 'absent')
        self.assertTrue(doc['diagnostics']['collection_complete'])
        self.assertTrue(all('claim_unknown' not in r for r in doc['stages']))

    def test_the_real_head_returns_absent_only_for_a_confirmed_not_found(self):
        def source(code):
            def head_object(**kw):
                if code is None:
                    return {}
                error = RuntimeError('AWS S3 operation failed')
                error.code = code
                raise error
            store = mock.Mock(bucket='chain', account_id='111122223333')
            store.client.head_object = head_object
            return ce.AwsSources(store, ENV, CHAIN, RUN, 'org/kit', {})
        self.assertIs(source(None).head('k'), True)
        for code in ('404', 'NoSuchKey', 'NotFound'):
            self.assertIs(source(code).head('k'), False, code)
        for code in ('403', 'AccessDenied', 'SlowDown', 'RequestTimeout', 'Timeout', 'LaunchFailed', 'Unknown', None.__class__.__name__):
            self.assertIsNone(source(code).head('k'), code)
        plain = mock.Mock(bucket='chain', account_id='1')
        plain.client.head_object = mock.Mock(side_effect=OSError('network down'))
        self.assertIsNone(ce.AwsSources(plain, ENV, CHAIN, RUN, 'org/kit', {}).head('k'))

    def test_the_guard_is_read_from_the_state_bucket_not_the_chain_bucket(self):
        seen = []
        store = mock.Mock(bucket='chain-bucket', account_id='111122223333')
        store.client.head_object = lambda **kw: seen.append((kw['Bucket'], kw['Key'])) or {}
        src = ce.AwsSources(store, ENV, CHAIN, RUN, 'org/kit', {})
        src.head('guards/environments/%s.lock' % ENV, bucket='state-bucket')
        src.head('environments/%s/execution-claims/x.json' % ENV)
        self.assertEqual(seen, [('state-bucket', 'guards/environments/%s.lock' % ENV), ('chain-bucket', 'environments/%s/execution-claims/x.json' % ENV)])

    def test_the_ownership_record_is_absent_only_when_not_found_and_unknown_on_any_other_error(self):
        def make(head_value, body=b'{"status": "released", "chain_id": "c"}'):
            store = mock.Mock(bucket='chain', account_id='111122223333')
            src = ce.AwsSources(store, ENV, CHAIN, RUN, 'org/kit', {})
            src.head = lambda key, bucket=None: head_value
            src._get = lambda key: body
            return src
        self.assertEqual(make(True).ownership(), {'status': 'released', 'chain_id': 'c'})
        self.assertIsNone(make(False).ownership())
        def failing(key):
            raise RuntimeError('denied')
        src = make(None)
        src._get = failing
        with self.assertRaises(RuntimeError):
            src.ownership()                                                     # unknown: raised, so the collector records "unknown", not "absent"


class BothProfiles(unittest.TestCase):
    def test_the_reference_chain_adds_observation_and_rancher_stages(self):
        needs = reference_needs()
        doc = ce.build(dict(CONTEXT, environment='sandboxkit', profile='rdi-reference'), needs, Src(needs))
        stages = {r['stage'] for r in doc['stages']}
        self.assertTrue({'observation', 'rancher', 'platform', 'mosip', 'teardown'} <= stages)
        self.assertEqual(doc['profile'], 'rdi-reference')
        selection = ce.build(CONTEXT, selection_needs(), Src(selection_needs()))
        self.assertFalse({'observation', 'rancher'} & {r['stage'] for r in selection['stages']})


class Isolation(unittest.TestCase):
    def test_every_source_can_fail_and_the_record_still_builds_and_says_what_could_not_run(self):
        needs = selection_needs('fails_once')
        for failing in ('jobs', 'state', 'list', 'signature', 'tls', 'inventory', 'ownership', 'head'):
            with self.subTest(failing):
                doc = ce.build(CONTEXT, needs, Src(needs, fail=[failing]))
                self.assertGreaterEqual(doc['diagnostics']['not_ok'], 1)
                self.assertNotIn(SECRET, json.dumps(doc))                       # the exception text never reaches the record
                self.assertIn('could_not_run', json.dumps(doc['diagnostics']))
                self.assertTrue(doc['stages'])

    def test_all_sources_failing_at_once_still_yields_a_record(self):
        needs = selection_needs()
        doc = ce.build(CONTEXT, needs, Src(needs, fail=['jobs', 'state', 'list', 'signature', 'tls', 'inventory', 'ownership', 'head']))
        self.assertTrue(doc['stages'])
        self.assertEqual(doc['inventory'], {'observed': False})
        self.assertEqual(doc['release'], {'ownership_status': 'unknown', 'ownership_chain': None, 'guard_state': 'unknown'})     # unreadable is not absent
        self.assertFalse(doc['diagnostics']['collection_complete'])

    def test_cancelled_jobs_are_recorded_as_cancelled_with_the_phase_that_was_running(self):
        needs = selection_needs()
        needs['platform_apply'] = node('cancelled')
        doc = ce.build(CONTEXT, needs, Src(needs))
        row = next(r for r in doc['stages'] if r['job'] == 'platform_apply')
        self.assertEqual(row['result'], 'cancelled')
        self.assertEqual(row['failure_phase'], 'unlocated')                      # no failed step named: still a fixed label, never an error
        self.assertTrue(doc['teardown']['apply'] == 'success')


class Output(unittest.TestCase):
    def doc(self, needs=None, **kw):
        needs = needs or selection_needs('fails_once')
        return ce.build(CONTEXT, needs, Src(needs, **kw))

    def test_the_complete_document_with_secret_named_objects_serializes_to_valid_json_and_keeps_its_evidence(self):
        needs = selection_needs('fails_once')
        doc = ce.build(CONTEXT, needs, Src(needs, claims=[claim_for('capacity', 'deploy', 1)], ownership={'status': 'released', 'chain_id': CHAIN}))
        live = 'Zx9-live-secret-Q-value'
        doc['credentials'] = {'password': 'p"w', 'nested': {'token': 'abc', 'list': ['x', {'secret': 1}]}, 'count': 2, 'present': ['keycloak_admin_password']}
        doc['bindings']['extra'] = {'secrets': [live, 'ok'], 'api_key': 12345, 'api_key_count': 1}
        doc['stages'][0]['note'] = 'connect user=app pw=%s url=https://x.example.org/p?code=abc#f' % live
        raw = ds.cap_json(doc, live_values=[live])
        parsed = json.loads(raw)                                                  # the actual complete document must always parse
        self.assertNotIn(live.encode(), raw)
        for leaked in (b'p\\"w', b'"abc"', b'code=abc', b'#f'):
            self.assertNotIn(leaked, raw)
        self.assertEqual((parsed['environment'], parsed['chain_id'], parsed['deployment_generation'], parsed['commit']), (ENV, CHAIN, GEN, COMMIT))
        self.assertEqual(len(parsed['stages']), len(doc['stages']))
        cap = next(r for r in parsed['stages'] if r['job'] == 'capacity_apply')
        self.assertEqual((cap['digests'], cap['claim'], cap['started_at']), (doc['stages'][[r['job'] for r in doc['stages']].index('capacity_apply')]['digests'],
                                                                              [{'action': 'deploy', 'id': claim_for('capacity', 'deploy', 1)}], '2026-11-21T10:00:00Z'))
        self.assertEqual(parsed['bindings']['credentials'], doc['bindings']['credentials'])      # counts and names of credentials survive
        self.assertEqual(parsed['bindings']['tls'], doc['bindings']['tls'])
        self.assertEqual(parsed['credentials']['count'], 2)
        self.assertEqual(parsed['credentials']['password'], '<redacted>')
        self.assertEqual(parsed['bindings']['extra']['api_key'], '<redacted>')
        self.assertEqual(parsed['bindings']['extra']['api_key_count'], 1)
        self.assertEqual(parsed['recovery']['passes'][0]['normalized_failure_signature'], doc['recovery']['passes'][0]['normalized_failure_signature'])
        self.assertEqual(parsed['release'], doc['release'])
        self.assertEqual(parsed['diagnostics'], doc['diagnostics'])

    def test_the_stored_detail_parses_as_json_when_written(self):
        calls = []
        store = mock.Mock(client=mock.Mock(put_object=lambda **kw: calls.append(kw)), bucket='b', account_id='111122223333', kms_key_arn='arn:kms')
        needs = selection_needs('fails_once')
        doc = ce.build(CONTEXT, needs, Src(needs))
        doc['credentials'] = {'password': 'x'}
        ce.store_detail(doc, store, ENV, CHAIN, RUN)
        self.assertEqual(json.loads(calls[0]['Body'])['credentials'], {'password': '<redacted>'})

    def test_the_public_summary_is_bounded_redacted_and_holds_no_value_or_path(self):
        doc = self.doc()
        doc['stored_at'] = 'environments/%s/chains/%s/evidence/%d/chain-evidence.json' % (ENV, CHAIN, RUN)
        text = ds.public_lines(ce.summary_lines(doc))
        self.assertLessEqual(len(text.encode()), ds.MAX_SUMMARY_BYTES + 60)
        for needle in (SECRET, 'password', 'kubeconfig', '/home/runner', 'BEGIN'):
            self.assertNotIn(needle, text)
        self.assertIn('mosip pass 0 attempt 1', text)
        self.assertIn('survivor audit passed', text)
        self.assertIn('detail (protected)', text)

    def test_a_chain_with_a_huge_needs_context_still_fits_the_summary_limit(self):
        needs = selection_needs()
        for i in range(400):
            needs['esignet_core_x%d' % i] = node('success')
        text = ds.public_lines(ce.summary_lines(self.doc(needs)))
        self.assertLessEqual(len(text.encode()), ds.MAX_SUMMARY_BYTES + 60)

    def test_non_digest_output_values_never_enter_the_record(self):
        needs = selection_needs()
        needs['capacity_plan']['outputs']['plan_sha256'] = 'password=' + SECRET
        needs['capacity_plan']['outputs']['kubeconfig'] = SECRET
        text = json.dumps(self.doc(needs))
        self.assertNotIn(SECRET, text)

    def test_the_detail_is_written_once_under_the_chain_in_the_protected_store(self):
        calls = []
        client = mock.Mock(put_object=lambda **kw: calls.append(kw))
        store = mock.Mock(client=client, bucket='chain-bucket', account_id='111122223333', kms_key_arn='arn:kms')
        key = ce.store_detail(self.doc(), store, ENV, CHAIN, RUN)
        self.assertEqual(key, 'environments/%s/chains/%s/evidence/%d/chain-evidence.json' % (ENV, CHAIN, RUN))
        self.assertEqual((calls[0]['IfNoneMatch'], calls[0]['ServerSideEncryption']), ('*', 'aws:kms'))
        self.assertNotIn(SECRET.encode(), calls[0]['Body'])

    def test_main_never_fails_the_run_whatever_goes_wrong(self):
        for env in ({}, {'NEEDS_JSON': 'not json'}, {'NEEDS_JSON': json.dumps(selection_needs())}):
            with self.subTest(env), mock.patch.dict(os.environ, env, clear=False), mock.patch('sys.stdout', new_callable=io.StringIO) as out:
                self.assertEqual(ce.main(['--environment', 'no-such-env', '--chain-id', CHAIN]), 0)
                self.assertIn('Recovery, teardown, inventory and release are unaffected', out.getvalue())


JOURNEY_RECORD = {'sites': [
    {'site': 'admin', 'deployed_by_profile': True, 'candidates': [
        {'path': '/', 'status': 404, 'layer': 'nginx_answered_no_envoy_header', 'envoy_header_present': False, 'body_bytes': 0,
         'server': 'nginx', 'set-cookie': 'S=' + SECRET}]},
    {'site': 'keycloak_admin_console', 'deployed_by_profile': True, 'sign_in': 'not_attempted', 'sign_in_form_presented': False, 'candidates': [
        {'path': '/auth/admin/master/console/', 'status': 200, 'layer': 'istio_envoy_handled', 'envoy_header_present': True, 'body_bytes': 4096,
         'form_wait': 'absent_after_wait', 'sign_in_form_present': False}]}]}
ROUTING_FINDINGS = {'table_status': {'gateways': 'ok', 'virtualservices': 'ok', 'services': 'ok', 'endpoints': 'failed', 'ingress-pods': 'ok', 'nginx-front': 'ok'},
                    'hosts': {'admin.d.example': {'first_hop_not_seen': 'front_nginx_server_name'}, 'iam.d.example': {'first_hop_not_seen': None}},
                    'pod_to_service_tcp': {'istio-ingressgateway-80': {'ran': True, 'tcp_connect': True, 'note': SECRET}},
                    'pod_dns_resolution_tested': False, 'not_collected': ['routing-endpoints']}


class WindowSrc(Src):
    journey, routing = JOURNEY_RECORD, ROUTING_FINDINGS

    def read_json(self, key):
        if key.endswith('vpn-journey/diagnostics/1/journey-record.json'):
            if self.journey is None:
                raise RuntimeError('missing password=' + SECRET)
            return self.journey
        if key.endswith('vpn-journey/net-diagnostics/1/routing-findings.json'):
            if self.routing is None:
                raise RuntimeError('missing')
            return self.routing
        return super().read_json(key)


class FailureWindow(unittest.TestCase):
    def needs(self, journey='failure', routing='success'):
        n = selection_needs()
        n.update({'vpn_journey': node(journey), 'routing_diag': node(routing)})
        return n

    def test_a_failed_journey_records_the_layer_form_state_and_the_per_host_first_missing_hop(self):
        needs = self.needs()
        doc = ce.build(CONTEXT, needs, WindowSrc(needs))
        window = doc['failure_window']
        self.assertEqual(window['unavailable'], [])
        admin = window['journey'][0]['candidates'][0]
        self.assertEqual((admin['status'], admin['layer'], admin['envoy_header_present']), (404, 'nginx_answered_no_envoy_header', False))
        self.assertEqual(window['routing']['first_hop_not_seen'], {'admin': 'front_nginx_server_name', 'iam': None})
        self.assertEqual(window['routing']['table_status']['endpoints'], 'failed')
        self.assertFalse(window['routing']['pod_dns_resolution_tested'])
        self.assertNotIn(SECRET, json.dumps(doc))                       # a stray value in a source record is not copied through
        self.assertNotIn('set-cookie', json.dumps(window))

    def test_the_public_summary_prints_only_labels_numbers_and_booleans(self):
        needs = self.needs()
        text = '\n'.join(ce.summary_lines(ce.build(CONTEXT, needs, WindowSrc(needs))))
        self.assertIn('journey admin / status 404 layer nginx_answered_no_envoy_header envoy=False body_bytes=0', text)
        self.assertIn('form_wait absent_after_wait', text)
        self.assertIn('routing first hop not seen: admin=front_nginx_server_name iam=-', text)
        self.assertIn('routing tables:', text)
        self.assertIn('endpoints=failed', text)
        self.assertNotIn(SECRET, text)

    def test_unreadable_source_records_are_reported_as_unavailable_never_as_a_clean_window(self):
        class Missing(WindowSrc):
            journey, routing = None, None
        needs = self.needs()
        doc = ce.build(CONTEXT, needs, Missing(needs))
        self.assertEqual(sorted(doc['failure_window']['unavailable']), ['journey_record', 'routing_findings'])
        self.assertFalse(doc['diagnostics']['collection_complete'])
        text = '\n'.join(ce.summary_lines(doc))
        self.assertIn('failure window unavailable: journey_record routing_findings', text)
        self.assertNotIn(SECRET, json.dumps(doc))

    def test_a_clean_chain_has_no_window_and_a_hostile_label_prints_as_unknown(self):
        needs = self.needs(journey='success', routing='skipped')
        self.assertIsNone(ce.build(CONTEXT, needs, WindowSrc(needs))['failure_window'])
        class Hostile(WindowSrc):
            routing = {'table_status': {'gateways': 'ok'}, 'hosts': {'admin.d.example': {'first_hop_not_seen': 'password=' + SECRET}},
                       'pod_to_service_tcp': {}, 'pod_dns_resolution_tested': False, 'not_collected': []}
        needs = self.needs()
        text = '\n'.join(ce.summary_lines(ce.build(CONTEXT, needs, Hostile(needs))))
        self.assertIn('admin=?', text)
        self.assertNotIn(SECRET, text)


class Wiring(unittest.TestCase):
    def workflow(self):
        out = subprocess.run(['ruby', '-ryaml', '-rjson', '-e', 'puts JSON.dump(YAML.load_file(ARGV[0]))', str(KIT / '.github/workflows/sandbox-kit-orchestrator.yml')],
                             capture_output=True, text=True, check=True).stdout
        return json.loads(out)['jobs']

    def test_the_evidence_job_is_last_non_gating_and_needed_by_nothing(self):
        jobs = self.workflow()
        job = jobs['chain_evidence']
        self.assertTrue(job['continue-on-error'])
        self.assertIn('always()', job['if'])
        self.assertTrue({'inventory', 'abandon', 'teardown_apply', 'mosip_apply_r4', 'net_diag_mosip', 'routing_diag',
                         'public_entry_publish', 'public_entry_public_probe', 'public_entry_private_probe', 'public_entry_probe_cleanup'} <= set(job['needs']))
        for name, other in jobs.items():
            needs = other.get('needs', [])
            needs = [needs] if isinstance(needs, str) else needs
            self.assertNotIn('chain_evidence', needs, name)                   # no stage, recovery, teardown, inventory or release waits for it
        step = next(s for s in job['steps'] if 'chain_evidence.py' in str(s.get('run', '')))
        self.assertTrue(step['continue-on-error'])

    def test_every_job_the_orchestrator_runs_is_known_to_the_collector_or_is_not_a_stage_job(self):
        jobs = self.workflow()
        unknown = [n for n in jobs if ce.parse_job(n) is None and not re.match(r'^(resolve_profile|status|cancel|drill_|authorize_start|tls_prepare|start|resume_|destroy_|end_|op_|keep_deployment|register_app|chain_evidence|esignet_)', n)]
        self.assertEqual(unknown, [])


if __name__ == '__main__':
    unittest.main()
