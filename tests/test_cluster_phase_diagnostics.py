"""Failure output stays readable after credential masking and is retained under SSE-KMS."""
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import datetime
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
REVIEW_WORKFLOW = KIT / '.github/workflows/sandbox-kit-chain-cluster-review.yml'
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_stage_output
import cluster_phase_diagnostics as diagnostics
import reference_runtime


FUTURE = lambda: (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=2)).strftime('%Y-%m-%dT%H:%M:%SZ')


class Client:
    def __init__(self):
        self.objects = {}

    def put_object(self, **kwargs):
        assert kwargs['IfNoneMatch'] == '*'
        assert kwargs['ServerSideEncryption'] == 'aws:kms'
        self.objects[kwargs['Key']] = kwargs['Body']

    def get_object(self, **kwargs):
        return {'Body': io.BytesIO(self.objects[kwargs['Key']])}

    def head_object(self, **kwargs):
        body = self.objects[kwargs['Key']]
        return {'ContentLength': len(body), 'ServerSideEncryption': 'aws:kms',
                'SSEKMSKeyId': Store.kms_key_arn, 'ETag': '"fixture"', 'VersionId': 'v1'}


class Store:
    bucket = 'bucket'
    account_id = '123456789012'
    kms_key_arn = 'arn:aws:kms:ap-south-1:123456789012:key/k'

    def __init__(self):
        self.client = Client()


class DiagnosticsTests(unittest.TestCase):
    def test_stage_diagnostics_cover_incomplete_jobs_and_not_ready_pods_in_all_stage_namespaces(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            kubectl, kubeconfig = root / 'kubectl', root / 'kubeconfig'
            kubectl.write_bytes(b'locked kubectl')
            kubeconfig.write_bytes(b'private kubeconfig')
            kubectl.chmod(0o700)
            kubeconfig.chmod(0o600)
            records = [{'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
                       for path in (kubectl, kubeconfig)]
            review = root / 'approved-stage.json'
            review.write_text(json.dumps({
                'environment': 'hackathon-small',
                'expires_at': FUTURE(),
                'bound_files': records,
                'stages': {'mosip': {'bound_files': records,
                    'bootstrap': {'kubernetes': {'kubectl': records[0],
                                                 'kubeconfigs': {'main': records[1]}}}}}}))
            plan = root / 'plan.json'
            plan.write_text(json.dumps({'resource_changes': [
                {'type': 'helm_release', 'change': {'after': {'namespace': 'keymanager'}}},
                {'type': 'kubernetes_namespace_v1', 'change': {'after': {'metadata': [{'name': 'identity'}]}}},
            ]}))
            calls = []

            def invoke(self, phase, argv, timeout=1200, input=None, diagnostic_values=None):
                calls.append((phase, argv, timeout))
                namespace = argv[argv.index('-n') + 1] if '-n' in argv else ''
                if 'jobs' in argv:
                    items = ([{'metadata': {'name': 'init-db'}, 'spec': {'completions': 1},
                              'status': {'active': 0, 'succeeded': 0, 'failed': 1}}]
                             if namespace == 'keymanager' else [])
                    return json.dumps({'items': items}).encode()
                if 'pods' in argv:
                    name = 'init-db-abc' if namespace == 'keymanager' else 'api-pending'
                    items = [{'metadata': {'name': name}, 'spec': {'containers': [{'name': 'init'}]} if namespace == 'keymanager' else {},
                        'status': {'phase': 'Failed' if namespace == 'keymanager' else 'Pending',
                                   'conditions': [{'type': 'Ready', 'status': 'False'}]}}]
                    if namespace == 'keymanager':
                        items.append({'metadata': {'name': 'init-db-ready',
                            'ownerReferences': [{'kind': 'Job', 'name': 'init-db'}]},
                            'status': {'phase': 'Running',
                                       'conditions': [{'type': 'Ready', 'status': 'True'}]}})
                    return json.dumps({'items': items}).encode()
                if 'events' in argv:
                    return json.dumps({'items': [{'involvedObject': {'name': 'init-db'},
                        'reason': 'BackoffLimitExceeded', 'type': 'Warning', 'message': 'Job failed'}]}).encode()
                if 'logs' in argv:
                    return b'initializer rejected password=diagnostic-secret\n'
                return b'workload describe condition: failed\n'

            with patch.dict(os.environ, {'KIT_OPERATION_GUARD': 'environment/hackathon-small'}), \
                 patch.object(reference_runtime.Commands, 'invoke', invoke):
                files = diagnostics.collect_stage_workload_diagnostics(review, plan, root / 'logs', 'mosip')

            self.assertIn('workloads/keymanager/job-init-db-describe.txt', files)
            self.assertIn('workloads/keymanager/job-init-db-events.txt', files)
            self.assertIn('workloads/keymanager/pod-init-db-abc-describe.txt', files)
            self.assertIn('workloads/keymanager/pod-init-db-ready-log.txt', files)
            self.assertIn('workloads/identity/pod-api-pending-log.txt', files)
            self.assertIn('workloads/incomplete-status.txt', files)
            self.assertIn('workloads/keymanager/pod-init-db-abc-termination.json', files)
            self.assertIn('workloads/keymanager/pod-init-db-abc-errors.txt', files)
            self.assertIn('workloads/keymanager/job-init-db-status.json', files)
            self.assertIn('workloads/keymanager/pod-init-db-abc.init.current.log', files)       # the whole log of the container, in its own file
            self.assertEqual(json.loads(files['workloads/keymanager/pod-init-db-abc-logs.json'])['init']['current']['truncated'], False)
            self.assertFalse([name for name in files if name.endswith('.previous.log')])        # nothing restarted, so no previous-container log is asked for
            self.assertFalse([name for name in files if name.endswith('-previous.txt')])           # nothing restarted, so no previous-container log is asked for
            self.assertIn('keymanager Job init-db:', files['workloads/incomplete-status.txt'].decode())
            namespace_status = files['workloads/namespace-status.txt'].decode()
            self.assertIn('keymanager: jobs=1 pods=2', namespace_status)
            self.assertIn('identity: jobs=0 pods=1', namespace_status)
            log_call = next(call for call in reversed(calls) if 'logs' in call[1])           # the routing reads of the mosip stage come after the pod logs
            self.assertIn('--tail=300', log_call[1])
            self.assertNotIn('--limit-bytes=3000', log_call[1])
            self.assertFalse(any(arg.startswith('--limit-bytes') for arg in log_call[1]))
            files['phase.stdout'] = ('ordinary line\n' * 250).encode()
            tail = diagnostics.bounded_tail(files, {'diagnostic-secret'})
            self.assertIn('== workloads/keymanager/job-init-db-describe.txt ==', tail)
            self.assertIn('== workloads/identity/pod-api-pending-log.txt ==', tail)
            self.assertIn('== workloads/namespace-status.txt ==', tail)
            self.assertIn('keymanager: jobs=1 pods=2', tail)
            self.assertIn('initializer rejected password=<redacted>', tail)
            self.assertNotIn('diagnostic-secret', tail)

    def collect_reference(self, stage, handoffs=('main', 'observ')):
        """Run the workload collector on a reference-shaped review and say which kubeconfig file the read used."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            tools = {'kubectl': b'locked kubectl', 'main': b'main kubeconfig', 'observ': b'observation kubeconfig'}
            paths = {}
            for name, raw in tools.items():
                paths[name] = root / name
                paths[name].write_bytes(raw)
                paths[name].chmod(0o700 if name == 'kubectl' else 0o600)
            record = lambda name: {'path': str(paths[name]), 'sha256': hashlib.sha256(tools[name]).hexdigest()}
            rows = [record(n) for n in tools]
            review = root / 'approved-stage.json'
            review.write_text(json.dumps({'environment': 'sandboxkit', 'expires_at': FUTURE(), 'bound_files': rows,
                'stages': {stage: {'bound_files': rows, 'bootstrap': {'kubernetes': {
                    'kubectl': record('kubectl'), 'kubeconfigs': {n: record(n) for n in handoffs}}}}}}))
            plan = root / 'plan.json'
            plan.write_text(json.dumps({'resource_changes': [{'type': 'helm_release', 'change': {'after': {'namespace': 'identity'}}}]}))
            used = []

            def invoke(self, phase, argv, timeout=1200, input=None, diagnostic_values=None):
                used.append(next(a for a in argv if a.startswith('--kubeconfig=')))
                if 'jobs' in argv or 'pods' in argv or 'events' in argv:
                    return json.dumps({'items': []}).encode()
                return b''

            with patch.dict(os.environ, {'KIT_OPERATION_GUARD': 'environment/sandboxkit'}), \
                 patch.object(reference_runtime.Commands, 'invoke', invoke):
                files = diagnostics.collect_stage_workload_diagnostics(review, plan, root / 'logs', stage)
            return files, {u.split('=', 1)[1].rsplit('/', 1)[1] for u in used}

    def test_a_reference_stage_reads_its_own_cluster_and_never_the_other_handoff(self):
        for stage, cluster in (('mosip', 'main'), ('platform', 'main'), ('observation', 'observ')):
            with self.subTest(stage=stage):
                files, kubeconfigs = self.collect_reference(stage)
                self.assertEqual(kubeconfigs, {cluster})
                self.assertIn('workloads/incomplete-status.txt', files)

    def test_a_platform_or_mosip_stage_also_retains_the_istio_routes_and_the_observation_stage_does_not(self):
        for stage, expected in (('platform', True), ('mosip', True), ('observation', False)):
            with self.subTest(stage=stage):
                files, _ = self.collect_reference(stage)
                self.assertEqual('routing/istio-routes.json' in files, expected)

    def test_the_istio_routes_say_which_gateway_selector_and_hosts_each_route_uses(self):
        import json as j
        gateways = j.dumps({'items': [{'metadata': {'namespace': 'keycloak', 'name': 'keycloak'}, 'spec': {'selector': {'istio': 'ingressgateway-internal'},
                            'servers': [{'port': {'number': 80, 'protocol': 'HTTP'}, 'hosts': ['iam.example.org']}]}},
                            {'metadata': {'namespace': 'istio-system', 'name': 'public'}, 'spec': {'selector': {'istio': 'ingressgateway'},
                            'servers': [{'port': {'number': 80, 'protocol': 'HTTP'}, 'hosts': ['api.example.org']}]}}]}).encode()
        routes = j.dumps({'items': [{'metadata': {'namespace': 'keycloak', 'name': 'keycloak'}, 'spec': {'hosts': ['*'], 'gateways': ['keycloak'],
                          'http': [{'match': [{'uri': {'prefix': '/'}}], 'route': [{'destination': {'host': 'keycloak.keycloak.svc.cluster.local'}}]}]}}]}).encode()
        result = j.loads(diagnostics.istio_routes(gateways, routes))
        iam = next(g for g in result['gateways'] if g['name'] == 'keycloak')
        self.assertEqual((iam['selector'], iam['servers'][0]['hosts']), ({'istio': 'ingressgateway-internal'}, ['iam.example.org']))
        self.assertEqual(result['virtualservices'][0]['destinations'], ['keycloak.keycloak.svc.cluster.local'])
        self.assertNotIn('errors', result)
        broken = j.loads(diagnostics.istio_routes(b'Command failed: boom', routes))
        self.assertEqual(broken['errors'], ['Gateways could not be read'])
        self.assertEqual(len(broken['virtualservices']), 1)

    def test_a_selection_stage_with_the_main_handoff_alone_is_still_read_and_a_missing_handoff_is_refused(self):
        _, kubeconfigs = self.collect_reference('mosip', handoffs=('main',))
        self.assertEqual(kubeconfigs, {'main'})
        with self.assertRaisesRegex(ValueError, 'cluster handoff required'):
            self.collect_reference('observation', handoffs=('main',))       # observation needs the Observation handoff

    def test_the_failure_step_accepts_every_stage_the_cluster_workflow_can_run(self):
        source = (KIT / 'scripts/operations/cluster_phase_diagnostics.py').read_text(encoding='utf-8')
        for stage in ('hosts', 'observation', 'rancher', 'platform', 'mosip'):
            self.assertIn("'%s'" % stage, source.split("'--stage'", 1)[1].split('\n', 1)[0])

    def test_cluster_apply_failure_diagnostics_run_under_the_chain_guard(self):
        workflow = (KIT / '.github/workflows/sandbox-kit-chain-cluster-apply.yml').read_text(encoding='utf-8')
        failure_step = workflow.split('      - name: Print masked cluster failure tail and retain full output', 1)[1]
        self.assertIn('with_guard.py', failure_step)
        self.assertIn('cluster_phase_diagnostics.py', failure_step)

    def test_mosip_review_workflow_retains_masterdata_failure_output(self):
        workflow = REVIEW_WORKFLOW.read_text(encoding='utf-8')
        self.assertIn('> "$RUNNER_TEMP/reference-logs/masterdata.log" 2>&1', workflow)
        self.assertIn('--action prepare-review', workflow)
        self.assertIn('steps.masterdata.outcome == \'failure\'', workflow)
        self.assertIn('Print masked MOSIP review failure and retain full diagnostics under SSE-KMS', workflow)

    def test_failed_mosip_review_keeps_masterdata_error_readable_and_protected(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory) / 'logs'
            work.mkdir()
            (work / 'masterdata.log').write_text(
                'Masterdata cache failed during input_binding (ValueError: Generator tool differs from lock)\n'
                'wireguard-secret-value\n')
            files = diagnostics.collect_diagnostics(work, 'mosip')
            tail = diagnostics.bounded_tail(files, {'wireguard-secret-value'})
            self.assertIn('Generator tool differs from lock', tail)
            self.assertNotIn('wireguard-secret-value', tail)

            store = Store()
            retained = diagnostics.retain_diagnostics('hackathon-small', 'chain-review', 'mosip', 1,
                                                       files, store=store, action='prepare-review')
            self.assertEqual(retained['evidence_prefix'],
                             'environments/hackathon-small/chains/chain-review/mosip/prepare-review/1/')
            saved = chain_stage_output.read('hackathon-small', 'chain-review', 'mosip', 'prepare-review', 1,
                                            'masterdata.log', store=store)
            self.assertIn(b'Generator tool differs from lock', saved)

    def test_failed_plan_is_selected_and_passwords_are_masked(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            work = root / 'logs'
            commands = work / 'commands'
            commands.mkdir(parents=True)
            (commands / 'platform-plan.json').write_text(json.dumps({'phase': 'platform-plan', 'status': 'failed'}))
            (commands / 'platform-plan.stderr').write_text('Error: rejected password=first-live-password\n')
            review = root / 'stage.json'
            review.write_text(json.dumps({'stages': {'platform': {}}}))
            review.chmod(0o600)
            files = diagnostics.collect_diagnostics(work, 'platform')
            tail = diagnostics.bounded_tail(files, ())
            self.assertIn('Error: rejected password=<redacted>', tail)
            self.assertNotIn('first-live-password', tail)
            self.assertIn(b'Error: rejected', files['phase.stderr'])

    def test_a_failed_post_apply_inspection_keeps_its_own_log_masked(self):
        # Run 45007385892: the inspection step failed after a good deploy, and the retained diagnostics held only the deploy's stage.log,
        # so the cause was unreadable. The inspection log is collected and masked like the others.
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory).resolve() / 'logs'
            (work / 'commands').mkdir(parents=True)
            (work / 'stage.log').write_text('{"action": "deploy"}\n')
            (work / 'inspection.log').write_text('ValueError: cluster read failed password=live-inspection-secret\n')
            files = diagnostics.collect_diagnostics(work, 'observation')
            self.assertIn('inspection.log', files)
            tail = diagnostics.bounded_tail(files, ())
            self.assertIn('cluster read failed password=<redacted>', tail)
            self.assertNotIn('live-inspection-secret', tail)
            store = Store()                                   # retained under the key the failed run's evidence used (observation/diagnostics/1/)
            retained = diagnostics.retain_diagnostics('sandboxkit', 'chain-45007385892', 'observation', 1, files, store=store)
            self.assertEqual(retained['evidence_prefix'], 'environments/sandboxkit/chains/chain-45007385892/observation/diagnostics/1/')
            saved = chain_stage_output.read('sandboxkit', 'chain-45007385892', 'observation', 'diagnostics', 1, 'inspection.log', store=store)
            self.assertIn(b'cluster read failed', saved)

    def test_failed_apply_retains_readable_full_error_and_prints_masked_bounded_tail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            work, commands = root / 'logs', root / 'logs' / 'commands'
            commands.mkdir(parents=True)
            tfvars = root / 'mosip.tfvars.json'
            tfvars.write_text(json.dumps({'mosip': {'clientPassword': 'live-app-password'}}))
            tfvars.chmod(0o600)
            bound = root / 'inputs.json'
            bound.write_text(json.dumps({'provider': {'clientSecret': 'chart-secret-value'}}))
            bound.chmod(0o600)
            review = root / 'approved-stage.json'
            review.write_text(json.dumps({'stages': {'mosip': {
                'tfvars_path': str(tfvars),
                'tfvars_sha256': hashlib.sha256(tfvars.read_bytes()).hexdigest(),
                'bound_files': [{'path': str(bound), 'sha256': hashlib.sha256(bound.read_bytes()).hexdigest(), 'private': True}],
            }}}))
            review.chmod(0o600)
            plan = root / 'prepared-plan.json'
            plan.write_text(json.dumps({'variables': {'p': {'sensitive': True, 'value': 'plan-secret-value'}}}))
            receipt = {'phase': 'mosip-deploy', 'status': 'failed', 'seconds': 1}
            (commands / 'mosip-deploy.json').write_text(json.dumps(receipt))
            (commands / 'mosip-deploy.stdout').write_text('apply started\n')
            (commands / 'mosip-deploy.stderr').write_text(
                'Error: missing namespace\n'
                'response contained live-app-password, chart-secret-value, and plan-secret-value\n')
            (work / 'stage.log').write_text('RuntimeError: Reviewed command failed\n')

            sensitive = diagnostics.credential_values(review, 'mosip', plan)
            files = diagnostics.collect_diagnostics(work, 'mosip')
            tail = diagnostics.bounded_tail(files, sensitive)
            self.assertIn('Error: missing namespace', tail)
            self.assertIn('<redacted>', tail)
            for value in ('live-app-password', 'chart-secret-value', 'plan-secret-value'):
                self.assertNotIn(value, tail)

            store = Store()
            retained = diagnostics.retain_diagnostics('hackathon-small', 'chain-1', 'mosip', 1,
                                                       files, store=store)
            prefix = 'environments/hackathon-small/chains/chain-1/mosip/diagnostics/1/'
            self.assertEqual(retained['evidence_prefix'], prefix)
            stderr = chain_stage_output.read('hackathon-small', 'chain-1', 'mosip', 'diagnostics', 1,
                                             'phase.stderr', store=store)
            self.assertIn(b'Error: missing namespace', stderr)
            self.assertIn(b'live-app-password', stderr)
            manifest = json.loads(store.client.objects[prefix + 'output-evidence.json'])
            self.assertEqual(manifest['files']['phase.stderr']['sha256'], hashlib.sha256(stderr).hexdigest())

    def test_public_tail_is_limited_to_200_lines_and_masks_common_live_credentials(self):
        raw = ('line %d\n' % n for n in range(205))
        output = diagnostics.bounded_tail({'phase.stderr': ''.join(raw).encode() +
                                           b'password=hunter2 bearer aabbccddeeff\n'}, ())
        lines = output.splitlines()
        self.assertLessEqual(len(lines), 200)
        self.assertNotIn('password=hunter2', output)
        self.assertNotIn('bearer aabbccddeeff', output)
        self.assertIn('line 204', output)

    def test_failed_hosts_bootstrap_keeps_remote_error_protected_and_prints_masked_tail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            work = root / 'logs'
            commands = work / 'commands'
            host_work = commands / 'hosts'
            host_work.mkdir(parents=True)
            (commands / 'hosts-bootstrap.json').write_text(json.dumps({
                'phase': 'hosts-bootstrap', 'status': 'failed', 'seconds': 21.4}))
            (commands / 'hosts-bootstrap.stderr').write_text(
                'RuntimeError: Reference host operation failed\n')
            (host_work / 'operations.log').write_text(
                '$ ssh ubuntu@10.0.0.2 systemctl status\n[failed stderr]\n'
                'permission denied; token=live-host-token\n')
            (work / 'stage.log').write_text('RuntimeError: Reviewed command failed\n')
            (work / 'network.log').write_text('wg-quick up completed\n')
            bound = root / 'review-input.json'
            bound.write_text(json.dumps({'apiToken': 'live-host-token'}))
            bound.chmod(0o600)
            review = root / 'approved-stage.json'
            review.write_text(json.dumps({'stages': {'hosts': {'bound_files': [{
                'path': str(bound), 'sha256': hashlib.sha256(bound.read_bytes()).hexdigest(), 'private': True}]}}}))
            review.chmod(0o600)

            sensitive = diagnostics.credential_values(review, 'hosts')
            files = diagnostics.collect_diagnostics(work, 'hosts')
            tail = diagnostics.bounded_tail(files, sensitive)
            self.assertIn('permission denied', tail)
            self.assertNotIn('live-host-token', tail)
            self.assertIn('10.0.0.2', tail)

            store = Store()
            diagnostics.retain_diagnostics('hackathon-small', 'chain-hosts', 'hosts', 1,
                                            files, store=store)
            retained = chain_stage_output.read('hackathon-small', 'chain-hosts', 'hosts', 'diagnostics', 1,
                                               'hosts/operations.log', store=store)
            self.assertIn(b'permission denied', retained)
            self.assertIn(b'live-host-token', retained)
            self.assertEqual(
                store.client.objects['environments/hackathon-small/chains/chain-hosts/hosts/diagnostics/1/hosts/operations.log'],
                retained)

class RetainedLogTail(unittest.TestCase):
    """The retained pod log keeps the END of the log (the failure), not the first bytes (chain-45513586185: the keygen error was cut off)."""
    def test_the_final_error_survives_a_log_of_very_long_json_lines(self):
        record = lambda n, text: json.dumps({'@timestamp': 't%d' % n, 'level': 'INFO', 'message': text}) 
        body = [record(n, 'x' * 4000) for n in range(40)]
        body.append(json.dumps({'@timestamp': 'last', 'level': 'ERROR', 'message': 'KeyStoreException: slot 0 is not initialized', 'stack_trace': 'y' * 5000 + ' at the root cause'}))
        kept = diagnostics.bound_log('\n'.join(body).encode()).decode()
        self.assertIn('KeyStoreException: slot 0 is not initialized', kept)
        self.assertIn('at the root cause', kept)
        self.assertLessEqual(len(kept.encode()), diagnostics.LOG_FILE_CAP + 40)
        self.assertIn('characters cut', kept)

    def test_only_the_last_lines_are_kept_and_the_whole_is_bounded_by_its_end(self):
        raw = '\n'.join('line %04d %s' % (n, 'z' * 380) for n in range(400)).encode()
        kept = diagnostics.bound_log(raw).decode()
        self.assertIn('line 0399', kept)
        self.assertNotIn('line 0300', kept)
        self.assertLessEqual(len(kept.encode()), diagnostics.LOG_FILE_CAP + 40)
        small = diagnostics.bound_log(b'a\nb\n')
        self.assertEqual(small, b'a\nb\n')

    def test_error_lines_find_an_error_that_is_not_among_the_last_lines(self):
        raw = b'start\nERROR the real cause\n' + b'\n'.join(b'ok %d' % n for n in range(200)) + b'\n'
        found = diagnostics.error_lines(raw).decode()
        self.assertIn('ERROR the real cause', found)
        self.assertEqual(diagnostics.error_lines(b'all fine\n'), b'No error-looking line in the fetched log.\n')
        many = b'\n'.join(b'ERROR e%d' % n for n in range(40))
        self.assertEqual(len(diagnostics.error_lines(many).decode().splitlines()), diagnostics.ERROR_LINES_KEPT)

    def test_termination_and_job_status_carry_the_exit_facts_and_no_log_content(self):
        pod = {'status': {'phase': 'Failed', 'containerStatuses': [{'name': 'keygen', 'ready': False, 'restartCount': 0, 'state': {'terminated': {
            'exitCode': 1, 'reason': 'Error', 'message': 'm' * 900, 'startedAt': 'a', 'finishedAt': 'b'}}, 'lastState': {}}]}}
        detail = diagnostics.termination_details(pod)
        self.assertEqual((detail['phase'], detail['containers'][0]['terminated']['exitCode'], detail['containers'][0]['terminated']['reason']), ('Failed', 1, 'Error'))
        self.assertEqual(len(detail['containers'][0]['terminated']['message']), 500)
        self.assertIsNone(detail['containers'][0]['lastTerminated'])
        job = {'spec': {'backoffLimit': 0, 'completions': 1}, 'status': {'failed': 1, 'conditions': [{'type': 'Failed', 'status': 'True', 'reason': 'BackoffLimitExceeded', 'message': 'Job has reached the specified backoff limit'}]}}
        status = diagnostics.job_status_details(job)
        self.assertEqual((status['backoffLimit'], status['failed'], status['conditions'][0]['reason']), (0, 1, 'BackoffLimitExceeded'))

    def test_the_failure_signature_still_uses_only_the_current_log_files_and_now_sees_the_final_error(self):
        import mosip_recovery
        current = diagnostics.bound_log(b'INFO start\nERROR KeyStoreException: slot 0 is not initialized\n')
        files = {'workloads/keymanager/pod-kernel-keygen-abc12-log.txt': current,
                 'workloads/keymanager/pod-kernel-keygen-abc12-previous.txt': b'ERROR an older container\n',
                 'workloads/keymanager/pod-kernel-keygen-abc12-errors.txt': b'ERROR copy of the above\n',
                 'workloads/keymanager/pod-kernel-keygen-abc12-termination.json': b'{"x": "ERROR in json"}'}
        lines = mosip_recovery.failure_signature(files)['lines']
        self.assertTrue(any('KeyStoreException' in line for line in lines))
        self.assertFalse(any('older container' in line or 'copy of the above' in line or 'in json' in line for line in lines))

class FullContainerLogs(unittest.TestCase):
    """Failed pods keep each container's whole available log (capped, the END kept, the cut reported) and the previous log where there is one."""
    def test_a_log_under_the_cap_is_kept_whole_and_one_over_it_keeps_its_end_and_says_so(self):
        small = b'line one\nERROR the end\n'
        data, info = diagnostics.cap_log(small, cap=1000)
        self.assertEqual((data, info['truncated'], info['bytes'], info['kept_bytes']), (small, False, len(small), len(small)))
        big = b''.join(b'%06d %s\n' % (n, b'x' * 90) for n in range(400)) + b'FATAL the last line\n'
        data, info = diagnostics.cap_log(big, cap=5000)
        self.assertTrue(info['truncated'])
        self.assertEqual((info['bytes'], info['kept_bytes'] <= 5000), (len(big), True))
        text = data.decode()
        self.assertTrue(text.startswith('[LOG TRUNCATED:'))
        self.assertIn('is %d bytes' % len(big), text)
        self.assertIn('the first %d bytes are not retained' % (len(big) - info['kept_bytes']), text)
        self.assertTrue(text.endswith('FATAL the last line\n'))
        body = text.split('\n', 1)[1]
        self.assertTrue(body.startswith('0'))                 # begins on a whole line
        self.assertEqual(body.splitlines()[0][:6].isdigit(), True)

    def test_the_exact_cap_is_not_a_truncation_and_one_byte_more_is(self):
        self.assertFalse(diagnostics.cap_log(b'a' * 100, cap=100)[1]['truncated'])
        self.assertTrue(diagnostics.cap_log(b'a' * 101, cap=100)[1]['truncated'])

    def test_a_single_giant_line_with_the_error_at_its_end_keeps_that_end(self):
        raw = b'start ' + b'y' * 20000 + b' FATAL KeyStoreException at the very end'
        data, info = diagnostics.cap_log(raw, cap=1000)
        self.assertTrue(info['truncated'])
        self.assertTrue(data.endswith(b'KeyStoreException at the very end'))
        self.assertNotIn(b'start ', data.split(b'\n', 1)[1])

    def test_the_real_cap_is_one_hundred_mebibytes_and_a_larger_log_keeps_its_last_hundred(self):
        self.assertEqual(diagnostics.LOG_CAP_BYTES, 100 * 1024 * 1024)
        line = b'{"level":"INFO","message":"' + b'z' * 1000 + b'"}\n'
        raw = line * (104 * 1024 * 1024 // len(line)) + b'{"level":"ERROR","message":"the real cause","stack_trace":"' + b'k' * 3000 + b' at the root"}\n'
        data, info = diagnostics.cap_log(raw)
        self.assertTrue(info['truncated'])
        self.assertLessEqual(info['kept_bytes'], diagnostics.LOG_CAP_BYTES)
        self.assertGreater(info['kept_bytes'], diagnostics.LOG_CAP_BYTES - 2000)
        self.assertTrue(data.endswith(b' at the root"}\n'))
        self.assertIn(b'the real cause', data[-4500:])

    def test_a_failed_read_is_recorded_not_mistaken_for_a_log(self):
        data, info = diagnostics.cap_log(b'Command failed: RuntimeError: previous terminated container not found\n')
        self.assertTrue(info['read_failed'])
        self.assertFalse(info['truncated'])

    def test_collection_reads_each_container_whole_with_no_tail_or_byte_limit_and_previous_only_where_it_exists(self):
        pods = {'items': [{'metadata': {'name': 'kernel-keygen-blf4z', 'ownerReferences': [{'kind': 'Job', 'name': 'kernel-keygen'}]},
                           'spec': {'initContainers': [{'name': 'wait'}], 'containers': [{'name': 'keygen'}, {'name': 'sidecar'}]},
                           'status': {'phase': 'Failed', 'conditions': [{'type': 'Ready', 'status': 'False'}],
                                      'initContainerStatuses': [{'name': 'wait', 'restartCount': 0, 'state': {'terminated': {'exitCode': 0}}}],
                                      'containerStatuses': [{'name': 'keygen', 'restartCount': 0, 'state': {'terminated': {'exitCode': 1, 'reason': 'Error'}}},
                                                            {'name': 'sidecar', 'restartCount': 2, 'state': {'running': {}}, 'lastState': {'terminated': {'exitCode': 137}}}]}}]}
        error_log = b'{"level":"INFO","message":"x"}\n' * 50 + b'{"level":"ERROR","message":"KeyStoreException: slot 0 is not initialized"}\n'
        calls = []
        files = {}
        mini = diagnostics._container_logs
        def call(arguments, timeout=60):
            calls.append(arguments)
            self.assertEqual(timeout, diagnostics.LOG_CALL_SECONDS)             # every log read is bounded in time
            if '--previous' in arguments:
                return b'previous sidecar run: crashed at start\n'
            return {'wait': b'waiting done\n', 'keygen': error_log, 'sidecar': b'sidecar current\n'}[arguments[arguments.index('-c') + 1]]
        merged, manifest, scanned = mini(call, files, 'workloads/keymanager/pod-kernel-keygen-blf4z', 'kernel-keygen-blf4z', 'keymanager', ['wait', 'keygen', 'sidecar'], pods['items'][0])
        for arguments in calls:
            self.assertFalse([a for a in arguments if a.startswith(('--tail', '--limit-bytes'))], arguments)
        self.assertEqual(sorted(files), ['workloads/keymanager/pod-kernel-keygen-blf4z.keygen.current.log', 'workloads/keymanager/pod-kernel-keygen-blf4z.sidecar.current.log',
                                         'workloads/keymanager/pod-kernel-keygen-blf4z.sidecar.previous.log', 'workloads/keymanager/pod-kernel-keygen-blf4z.wait.current.log'])
        self.assertEqual(files['workloads/keymanager/pod-kernel-keygen-blf4z.keygen.current.log'], error_log)
        self.assertEqual(sorted(manifest), ['keygen', 'sidecar', 'wait'])
        self.assertNotIn('previous', manifest['keygen'])
        self.assertIn('previous', manifest['sidecar'])
        self.assertFalse(manifest['keygen']['current']['truncated'])
        self.assertIn(b'KeyStoreException: slot 0 is not initialized', scanned)
        self.assertIn(b'[kernel-keygen-blf4z/keygen]', merged)

    def test_the_total_byte_budget_turns_later_containers_into_a_labelled_tail_and_the_deadline_stops_reading(self):
        files, calls = {}, []
        def call(arguments, timeout=60):
            calls.append(arguments)
            return b'x' * 600 + b'\nFATAL last\n' if '--tail=300' not in arguments else b'tail line\nFATAL tail end\n'
        budget = diagnostics.LogBudget(total=700)
        pod = {'status': {}}
        merged, manifest, scanned = diagnostics._container_logs(call, files, 'k', 'p', 'ns', ['a', 'b', 'c'], pod, budget)
        self.assertEqual([manifest[c]['current']['mode'] for c in 'abc'], ['full', 'full', 'tail_only_budget'])        # the budget is checked before a read, so one read can overshoot it by at most one container's cap
        self.assertIn('--tail=300', calls[2])
        self.assertTrue(files['k.c.current.log'].startswith(b'[LOG TRUNCATED: the'))
        self.assertTrue(files['k.c.current.log'].endswith(b'FATAL tail end\n'))
        self.assertEqual(manifest['c']['current']['truncated'], True)
        # the clock runs out: nothing more is read
        now = [0.0]
        budget = diagnostics.LogBudget(total=10 ** 9, seconds=100, clock=lambda: now[0])
        calls.clear()
        def slow(arguments, timeout=60):
            calls.append(arguments)
            now[0] += 60
            return b'log\n'
        merged, manifest, scanned = diagnostics._container_logs(slow, {}, 'k', 'p', 'ns', ['a', 'b', 'c', 'd'], pod, budget)
        self.assertEqual([manifest[c]['current']['mode'] for c in 'abcd'], ['full', 'full', 'not_read_deadline', 'not_read_deadline'])
        self.assertEqual(len(calls), 2)

    def test_a_failed_read_is_kept_visible_and_recorded_and_the_other_containers_are_still_read(self):
        def call(arguments, timeout=60):
            if '-c' in arguments and arguments[arguments.index('-c') + 1] == 'a':
                return b'Command failed: RuntimeError: container is waiting to start\n'
            return b'ok\nERROR b failed here\n'
        files = {}
        merged, manifest, scanned = diagnostics._container_logs(call, files, 'k', 'p', 'ns', ['a', 'b'], {'status': {}})
        self.assertTrue(manifest['a']['current']['read_failed'])
        self.assertFalse(manifest['b']['current']['read_failed'])
        self.assertIn(b'container is waiting to start', files['k.a.current.log'])
        self.assertIn(b'ERROR b failed here', scanned)

    def test_an_error_near_the_end_of_a_log_over_the_cap_survives_with_its_context_and_the_size_is_reported(self):
        context = b''.join(b'{"level":"INFO","message":"step %d %s"}\n' % (n, b'c' * 200) for n in range(300))
        raw = b'old ' * 400 + b'\n' + context + b'{"level":"ERROR","message":"keygen failed","stack_trace":"' + b's' * 3000 + b' root"}\n'
        def call(arguments, timeout=60):
            return raw
        files = {}
        merged, manifest, scanned = diagnostics._container_logs(call, files, 'k', 'p', 'ns', ['keygen'], {'status': {}}, diagnostics.LogBudget())
        data, info = diagnostics.cap_log(raw, cap=20000)
        self.assertTrue(info['truncated'])
        self.assertTrue(data.endswith(b' root"}\n'))
        self.assertIn(b'step 299', data)                          # the context just before the error is kept with it
        self.assertIn(('is %d bytes' % len(raw)).encode(), data.split(b'\n', 1)[0])
        self.assertIn(b'keygen failed', scanned)

    def test_the_full_logs_are_retained_but_never_printed_and_never_enter_the_failure_signature(self):
        import mosip_recovery
        files = {'workloads/ns/pod-a.keygen.current.log': b'ERROR secret-looking full log line\n' * 5,
                 'workloads/ns/pod-a.keygen.previous.log': b'ERROR older\n',
                 'workloads/ns/pod-a-log.txt': b'ERROR bounded end\n'}
        tail = diagnostics.bounded_tail(files, set())
        self.assertIn('pod-a-log.txt', tail)
        self.assertNotIn('current.log', tail)
        self.assertNotIn('previous.log', tail)
        lines = mosip_recovery.failure_signature(files)['lines']
        self.assertEqual(lines, ['ERROR bounded end'])


if __name__ == '__main__':
    unittest.main()
