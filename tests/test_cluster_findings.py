"""Structured, redacted, bounded findings from a failed cluster stage, on representative selection and reference failures."""
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(KIT / 'scripts/operations'), str(KIT / 'scripts/implementation')]
import cluster_phase_diagnostics as cpd
import diag_safety as ds

SECRET = 'Hunter2Hunter2-live-password'
CRASH = """Name:         postgres-init-abc12
Namespace:    postgres
Node:         ip-10-0-3-193/10.0.3.193
Init Containers:
  wait-for-db:
    State:          Terminated
      Reason:       Completed
      Exit Code:    0
    Ready:          True
    Restart Count:  0
Containers:
  postgres:
    Container ID:   containerd://abc
    State:          Waiting
      Reason:       CrashLoopBackOff
    Last State:     Terminated
      Reason:       Error
      Exit Code:    137
      Started:      Sat, 21 Nov 2026 10:00:00 +0000
      Finished:     Sat, 21 Nov 2026 10:00:07 +0000
    Ready:          False
    Restart Count:  6
Conditions:
  Type              Status
  Ready             False
Events:
  Warning  BackOff  3m  kubelet  Back-off restarting failed container
"""
PENDING = """Name:   mosip-esignet-0
Containers:
  esignet:
    State:          Waiting
      Reason:       ContainerCreating
    Ready:          False
    Restart Count:  0
"""
TERRAFORM = """\x1b[31m╷\x1b[0m
│ Error: context deadline exceeded
│
│   with helm_release.postgres,
│   on main.tf line 41, in resource "helm_release" "postgres":
│   41: resource "helm_release" "postgres" {
╵
Error: timed out waiting for the condition
  with helm_release.keycloak[0],
"""


def files(**extra):
    base = {'stage.log': (TERRAFORM + '\npassword=%s\nAuthorization: Bearer abcdefghijkl.mnopqr\nfetch https://iam.e1.example.org/x?code=abc\n' % SECRET).encode(),
            'workloads/postgres/pod-postgres-init-abc12-describe.txt': CRASH.encode(),
            'workloads/postgres/pod-postgres-init-abc12-events.txt': json.dumps([
                {'time': '2026-11-21T10:00:08Z', 'type': 'Warning', 'reason': 'BackOff', 'count': 9, 'message': 'Back-off restarting failed container password=%s' % SECRET}]).encode(),
            'workloads/mosip/pod-mosip-esignet-0-describe.txt': PENDING.encode(),
            'workloads/mosip/pod-mosip-esignet-0-events.txt': json.dumps([
                {'time': '2026-11-21T10:01:00Z', 'type': 'Warning', 'reason': 'FailedScheduling', 'count': 3, 'message': '0/2 nodes are available: insufficient memory'}]).encode()}
    base.update(extra)
    return base


class Findings(unittest.TestCase):
    def test_container_states_termination_reasons_exit_codes_and_restarts_are_extracted(self):
        found = cpd.structured_findings(files(), '2026-11-21T10:05:00Z', 'platform')
        pod = next(w for w in found['workloads'] if w['name'] == 'postgres-init-abc12')
        main = next(c for c in pod['containers'] if c['name'] == 'postgres')
        self.assertEqual((main['state'], main['reason'], main['last_state'], main['last_reason'], main['last_exit_code'], main['restart_count'], main['ready']),
                         ('Waiting', 'CrashLoopBackOff', 'Terminated', 'Error', 137, 6, 'False'))
        self.assertEqual((main['last_started'], main['last_finished']), ('Sat, 21 Nov 2026 10:00:00 +0000', 'Sat, 21 Nov 2026 10:00:07 +0000'))
        init = next(c for c in pod['containers'] if c['name'] == 'wait-for-db')
        self.assertEqual((init['state'], init['reason'], init['exit_code']), ('Terminated', 'Completed', 0))
        self.assertEqual((found['collected_at'], found['stage']), ('2026-11-21T10:05:00Z', 'platform'))

    def test_scheduling_and_pending_pods_are_reported_with_their_event_times(self):
        found = cpd.structured_findings(files())
        pending = next(w for w in found['workloads'] if w['name'] == 'mosip-esignet-0')
        self.assertEqual(pending['containers'][0]['reason'], 'ContainerCreating')
        self.assertEqual([(e['reason'], e['time']) for e in pending['scheduling']], [('FailedScheduling', '2026-11-21T10:01:00Z')])

    def test_the_failing_resource_helm_release_and_terraform_errors_are_named(self):
        found = cpd.structured_findings(files())
        self.assertEqual(found['failing_resources'], ['helm_release.postgres', 'helm_release.keycloak[0]'])
        self.assertEqual(found['helm_releases'], ['keycloak', 'postgres'])
        self.assertEqual(found['terraform_errors'][0], {'error': 'Error: context deadline exceeded', 'resource': 'helm_release.postgres'})

    def test_no_secret_token_query_or_key_reaches_the_findings(self):
        found = cpd.structured_findings(files(**{'phase.stderr': ('-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0\n-----END PRIVATE KEY-----\n').encode()}))
        raw = ds.cap_json(found, live_values=[SECRET]).decode()
        for leaked in (SECRET, 'abcdefghijkl', 'code=abc', 'MIIEvQIBADAN'):
            self.assertNotIn(leaked, raw)
        self.assertIn('https://iam.e1.example.org/x', raw)

    def test_a_malformed_describe_or_events_file_never_raises(self):
        found = cpd.structured_findings(files(**{'workloads/postgres/pod-postgres-init-abc12-events.txt': b'not json',
                                                 'workloads/mosip/pod-mosip-esignet-0-describe.txt': b'\xff\xfe garbage'}))
        self.assertEqual(len(found['workloads']), 2)

    def test_a_large_failure_is_bounded_and_says_how_much_was_not_listed(self):
        many = {}
        for i in range(60):
            many['workloads/ns/pod-p%d-describe.txt' % i] = CRASH.encode()
            many['workloads/ns/pod-p%d-events.txt' % i] = b'[]'
        found = cpd.structured_findings(many)
        self.assertEqual((len(found['workloads']), found['workloads_not_listed']), (cpd.MAX_WORKLOADS, 60 - cpd.MAX_WORKLOADS))
        self.assertLessEqual(len(ds.cap_json(found)), ds.MAX_ARTIFACT_BYTES + 200)


class PublicTail(unittest.TestCase):
    def test_the_public_tail_is_redacted_even_for_values_the_review_did_not_list(self):
        text = cpd.bounded_tail(files(), {SECRET})
        for leaked in (SECRET, 'abcdefghijkl', 'code=abc'):
            self.assertNotIn(leaked, text)

    def test_the_public_tail_never_exceeds_its_limit_whatever_the_stage_left(self):
        huge = {'stage.log': ('line %s\n' % ('x' * 280) * 5000).encode()}
        for i in range(80):
            huge['workloads/ns/pod-p%d-log.txt' % i] = ('log line %d %s\n' % (i, 'y' * 200) * 400).encode()
        text = cpd.bounded_tail(huge, set())
        self.assertLessEqual(len(text.encode()), cpd.MAX_PUBLIC_BYTES + 200)
        self.assertIn('earlier output not shown', text)


class Main(unittest.TestCase):
    def run_main(self, finder=None):
        retained = {}
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, 'stage.log').write_text(TERRAFORM + 'password=%s\n' % SECRET)
            patches = [mock.patch.object(cpd.dispatch, 'authorization_store', return_value=mock.Mock()), mock.patch.object(cpd.ke, 'load', return_value={}),
                       mock.patch.object(cpd, 'credential_values', return_value={SECRET}),
                       mock.patch.object(cpd, 'retain_diagnostics', side_effect=lambda *a, **k: retained.update(a[4]) or {'retained': True}),
                       mock.patch('sys.stdout', new_callable=io.StringIO)]
            if finder:
                patches.append(mock.patch.object(cpd, 'structured_findings', side_effect=finder))
            with patches[0], patches[1], patches[2], patches[3], patches[4] as out:
                for extra in patches[5:]:
                    extra.start()
                try:
                    cpd.main(['--environment', 'hackathon-small', '--chain-id', 'chain-123456', '--stage', 'platform', '--attempt', '1', '--work', tmp])
                finally:
                    mock.patch.stopall()
        return retained, out.getvalue()

    def test_findings_are_retained_and_the_public_output_holds_no_secret(self):
        retained, out = self.run_main()
        self.assertIn('findings.json', retained)
        self.assertEqual(json.loads(retained['findings.json'])['failing_resources'], ['helm_release.postgres', 'helm_release.keycloak[0]'])
        self.assertNotIn(SECRET, out)
        self.assertNotIn(SECRET.encode(), retained['findings.json'])

    def test_a_failure_while_building_the_findings_is_recorded_and_the_rest_is_still_retained(self):
        retained, out = self.run_main(finder=RuntimeError('boom password=%s' % SECRET))
        self.assertEqual(json.loads(retained['findings.json']), {'schema': 1, 'error': 'findings_failed', 'class': 'RuntimeError'})
        self.assertIn('stage.log', retained)
        self.assertNotIn(SECRET, out)


if __name__ == '__main__':
    unittest.main()
