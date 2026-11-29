"""PostgreSQL readiness check: separate layers, read-only, no retry, secrets never read out."""
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import types
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import postgres_readiness as pr


def pod(name, ns='kube-system', phase='Running', ready=True, host=False, job=False):
    return {'metadata': {'name': name, 'namespace': ns, 'ownerReferences': [{'kind': 'Job'}] if job else []},
            'spec': {'hostNetwork': host, 'containers': [{'name': 'c'}]},
            'status': {'phase': phase, 'containerStatuses': [{'ready': ready}]}}


PODS = json.dumps({'items': [pod('b'), pod('hn', host=True), pod('j', job=True), pod('nr', ready=False), pod('a', ns='a-ns')]})
OK = 'dns=ok\naddr=10.0.3.153\ntcp=ok\npg=ready\n'


def setUpModule():
    # These tests call the script's `main`, which configures the process-wide masking switch from the lab configuration (allow_sensitive_debug_logs: true). They
    # assume the protected default, so the switch is held there for this module and nothing leaks into the tests that follow.
    import unittest.mock
    import credential_redaction
    patcher = unittest.mock.patch.object(credential_redaction, 'configure_or_protected', return_value=False)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)
    credential_redaction.set_sensitive_debug(False)


class Runner:
    def __init__(self, outputs):
        self.outputs, self.calls = list(outputs), []

    def __call__(self, argv, timeout):
        self.calls.append(argv)
        if 'get' in argv:
            return types.SimpleNamespace(returncode=0, stdout=PODS, stderr='')
        return types.SimpleNamespace(returncode=0, stdout=self.outputs.pop(0) if self.outputs else '', stderr='')


def run(*outputs):
    runner = Runner(outputs)
    return pr.check('postgres.x.test', '5433', kubectl='kubectl', kubeconfig='kc', run=runner), runner


class ClassifyTests(unittest.TestCase):
    def test_each_layer_fails_separately(self):
        cases = {'dns=fail\naddr=\n': 'dns', 'dns=ok\naddr=1.2.3.4\ntcp=fail errno=113 No route to host\n': 'tcp',
                 'dns=ok\naddr=1.2.3.4\ntcp=ok\npg=not_ready errno=104\n': 'postgres', OK: None}
        for output, layer in cases.items():
            with self.subTest(layer=layer):
                result, _ = run(output)
                self.assertEqual((result['layer'], result['passed']), (layer, layer is None))

    def test_a_failure_records_the_resolved_address_and_network_state(self):
        result, _ = run('dns=ok\naddr=10.0.3.153\nnet_route=10.0.3.153 via 10.42.0.1\nnet_arp=10.0.3.153 0x1 0x0\n'
                        'tcp=fail errno=113 No route to host\n')
        self.assertEqual(result['resolved_address'], '10.0.3.153')
        self.assertEqual(len(result['route_and_neighbour_state']), 2)
        self.assertEqual(result['tcp'], 'fail errno=113 No route to host')

    def test_a_literal_address_skips_dns(self):
        self.assertTrue(run('dns=literal\naddr=10.0.3.153\ntcp=ok\npg=ready\n')[0]['passed'])

    def test_an_unusable_probe_tries_the_next_pod_then_fails_closed(self):
        result, runner = run('dns=unavailable\naddr=\n', OK)
        self.assertTrue(result['passed'])
        result, _ = run(*['dns=unavailable\n'] * 6)
        self.assertEqual((result['passed'], result['layer']), (False, 'probe_unavailable'))

    def test_pod_selection_skips_host_network_jobs_and_unready_pods(self):
        self.assertEqual(pr.candidates(json.loads(PODS)), [('a-ns', 'a', 'c'), ('kube-system', 'b', 'c')])
        self.assertEqual(pr.candidates(json.loads(PODS), host_network=True), [('kube-system', 'hn', 'c')])

    def test_pods_with_an_istio_sidecar_are_tried_last(self):
        meshed = pod('a-meshed', ns='a-ns')
        meshed['metadata']['annotations'] = {'sidecar.istio.io/status': '{}'}
        order = pr.candidates({'items': [meshed, pod('z-plain', ns='z-ns')]})
        self.assertEqual([row[1] for row in order], ['z-plain', 'a-meshed'])

    def test_a_failed_pod_probe_also_probes_the_node_network_and_never_changes_the_verdict(self):
        fail = 'dns=ok\naddr=1.2.3.4\ntcp=fail errno=113 No route to host\n'
        for node_output, expected in ((fail, 'tcp'), (OK, None)):
            with self.subTest(node=expected):
                result, runner = run(fail, node_output)
                self.assertEqual((result['passed'], result['layer']), (False, 'tcp'))
                self.assertEqual(result['node_network_probe']['passed'], expected is None)
                self.assertEqual(result['node_network_probe']['probe_pod'], 'kube-system/hn')
                self.assertEqual([a[3] for a in runner.calls], ['get', 'exec', 'exec'])
                # the node-network probe is given the resolved address, never the cluster-only name
                self.assertEqual(runner.calls[-1][-2:], ['1.2.3.4', '5433'])
                self.assertEqual(runner.calls[1][-2:], ['postgres.x.test', '5433'])

    def test_a_passing_pod_probe_runs_no_node_probe(self):
        result, runner = run(OK)
        self.assertNotIn('node_network_probe', result)
        self.assertEqual([a[3] for a in runner.calls], ['get', 'exec'])


class ReadOnlyTests(unittest.TestCase):
    def test_only_get_and_exec_run_and_a_failed_layer_is_not_retried(self):
        result, runner = run('dns=ok\naddr=1.2.3.4\ntcp=fail errno=113 x\n')
        verbs = [a[3] for a in runner.calls]
        self.assertEqual(verbs, ['get', 'exec', 'exec'])   # the pod probe, then one node-network probe; nothing is retried
        self.assertFalse(set(' '.join(sum(runner.calls, [])).split()) & {'apply', 'create', 'delete', 'run', 'patch', 'debug'})
        self.assertEqual(sum(1 for a in runner.calls if 'exec' in a), 2)
        self.assertNotIn('--timeout', ' '.join(sum(runner.calls, [])))


class TargetTests(unittest.TestCase):
    def test_the_mosip_stage_review_shape_names_no_freshness_service_and_the_default_section_is_used(self):
        """Found live (chain-45256486141 mosip apply): reference_template builds the MOSIP-stage postgres section WITHOUT freshness_service; the reader raised KeyError."""
        import reference_template
        self.assertEqual(pr.FRESHNESS_SERVICE, reference_template.FRESHNESS)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            os.chmod(root, 0o700)
            service = root / 'svc.conf'
            service.write_text(reference_template.postgres_services(['a', 'b'], address='10.0.1.4', password='x').decode())
            service.chmod(0o600)
            row = {'path': str(service), 'sha256': hashlib.sha256(service.read_bytes()).hexdigest()}
            review = root / 'review.json'
            review.write_text(json.dumps({'stages': {'mosip': {'bound_files': [row], 'bootstrap': {
                'postgres': {'service_file': row, 'services': {'a': 'kit_a', 'b': 'kit_b'}, 'in_cluster': True}}}}}))
            self.assertEqual(pr.read_target(review), ('10.0.1.4', '5433'))
            service.write_text('[kit_a]\nhost=10.0.1.4\nport=5433\n')
            row['sha256'] = hashlib.sha256(service.read_bytes()).hexdigest()
            review.write_text(json.dumps({'stages': {'mosip': {'bound_files': [row], 'bootstrap': {'postgres': {'service_file': row}}}}}))
            with self.assertRaisesRegex(ValueError, 'no kit_freshness section'):
                pr.read_target(review)

    def test_host_and_port_come_from_the_bound_service_file_and_the_password_is_not_returned(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            os.chmod(root, 0o700)
            service = root / 'svc.conf'
            service.write_text('[kit_freshness]\nhost=postgres.x.test\nport=5433\npassword=SECRETVALUE\n')
            service.chmod(0o600)
            row = {'path': str(service), 'sha256': hashlib.sha256(service.read_bytes()).hexdigest()}
            review = root / 'review.json'
            review.write_text(json.dumps({'stages': {'mosip': {'bound_files': [row], 'bootstrap': {
                'postgres': {'service_file': row, 'freshness_service': 'kit_freshness'}}}}}))
            self.assertEqual(pr.read_target(review), ('postgres.x.test', '5433'))
            service.write_text('[kit_freshness]\nhost=evil;rm\nport=5433\n')
            with self.assertRaises(ValueError):
                pr.read_target(review)


class SelectionTargetTests(unittest.TestCase):
    """The hackathon MOSIP review has bootstrap.kubernetes only (the shape that crashed run 44780169949)."""

    def review(self, directory, bootstrap):
        path = Path(directory, 'review.json')
        path.write_text(json.dumps({'environment': 'hackathon-small', 'stages': {'mosip': {
            'bootstrap': bootstrap, 'bound_files': []}}}))
        return path

    def test_a_selection_review_without_a_postgres_section_uses_the_environment_domain_and_port_5433(self):
        with tempfile.TemporaryDirectory() as directory:
            review = self.review(directory, {'kubernetes': {}, 'masterdata_contract': {}, 'workload_contract': {}})
            self.assertEqual(pr.read_target(review, 'mosip', 'hackathon-small', domain_of=lambda name: name + '.example.test'),
                             ('postgres.hackathon-small.example.test', '5433'))
            import kit_machines
            host, port = pr.read_target(review, 'mosip', 'hackathon-small')
            self.assertEqual((host, port), ('postgres.' + kit_machines.environment('hackathon-small')['domain'], '5433'))

    def test_an_unsafe_derived_name_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            review = self.review(directory, {'kubernetes': {}})
            with self.assertRaises(ValueError):
                pr.read_target(review, 'mosip', 'x', domain_of=lambda name: 'bad;host')

    def test_a_crash_inside_the_check_is_logged_for_the_failure_diagnostics_and_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory, 'preflight.log')
            with self.assertRaises(SystemExit) as caught:
                pr.main(['--environment', 'e', '--chain-id', 'chain-1', '--attempt', '1',
                         '--review', str(Path(directory, 'missing.json')), '--log', str(log)])
            self.assertEqual(caught.exception.code, 1)
            self.assertIn('could not run', log.read_text())


class ProbeScriptTests(unittest.TestCase):
    """The real probe script, run locally against a local listener."""

    def probe(self, host, port):
        return pr.parse(subprocess.run(['sh', '-c', pr.PROBE, 'sh', host, str(port)], capture_output=True, text=True, timeout=60).stdout)

    def test_ready_server_closed_port_and_unresolvable_name(self):
        server = socket.socket()
        server.bind(('127.0.0.1', 0))
        server.listen(1)
        port = server.getsockname()[1]

        def answer():
            connection, _ = server.accept()
            connection.recv(8)
            connection.sendall(b'N')
            connection.close()
        thread = threading.Thread(target=answer)
        thread.start()
        fields = self.probe('127.0.0.1', port)
        thread.join()
        server.close()
        self.assertEqual((pr.classify(fields), fields['dns'], fields['pg']), (None, 'literal', 'ready'))
        closed = self.probe('127.0.0.1', port)
        self.assertEqual(pr.classify(closed), 'tcp')
        self.assertEqual(pr.classify(self.probe('no-such-host.invalid', 5433)), 'dns')


class InconclusiveTests(unittest.TestCase):
    BARE = 'dns=ok\naddr=10.0.3.250\ntcp_tool=bash\ntcp=fail\n'                 # what the in-pod probe printed in chain 44874837951

    def test_a_failure_with_no_reason_is_inconclusive_and_the_next_pod_decides(self):
        result, runner = run(self.BARE, OK)
        self.assertTrue(result['passed'])                                         # a conclusive pass in the next pod passes
        self.assertEqual([a[3] for a in runner.calls], ['get', 'exec', 'exec'])
        self.assertTrue(result['candidates_tried'][0]['inconclusive'])
        self.assertEqual((result['candidates_tried'][0]['tcp_tool'], result['candidates_tried'][0]['layer']), ('bash', 'probe_unavailable'))

    def test_a_conclusive_failure_in_the_next_pod_is_still_a_tcp_failure(self):
        result, _ = run(self.BARE, 'dns=ok\naddr=10.0.3.250\ntcp_tool=bash\ntcp=fail bash: connect: Connection refused\n', OK)
        self.assertEqual((result['passed'], result['layer']), (False, 'tcp'))

    def test_when_every_pod_is_inconclusive_the_check_fails_closed_with_the_node_probe_as_evidence(self):
        result, runner = run(*([self.BARE] * 5 + [OK]))
        self.assertEqual((result['passed'], result['layer']), (False, 'probe_unavailable'))
        self.assertGreaterEqual(result['inconclusive_pod_probes'], 1)
        self.assertTrue(all(t['inconclusive'] for t in result['candidates_tried']))
        self.assertIn('node_network_probe', result)                               # evidence only: it does not change the verdict
        self.assertFalse(result['passed'])

    def test_a_reasonless_failure_can_never_make_the_check_pass(self):
        for output in (self.BARE, 'dns=ok\naddr=1.2.3.4\ntcp=fail\n', 'dns=ok\naddr=1.2.3.4\ntcp=fail   \n'):
            result, _ = run(*([output] * 6))
            self.assertFalse(result['passed'], output)

    def test_the_probe_writes_no_file_and_reports_the_shell_message_it_captured(self):
        self.assertNotRegex(pr.PROBE, r'>>?\s*/(?!dev/)')                                # no redirect to any path: nothing is written
        self.assertNotIn('probe-err', pr.PROBE)
        self.assertNotIn('<<', pr.PROBE)                                           # no here-document: some shells keep one in a temporary file
        self.assertIn('[ -w /tmp ]', pr.PROBE)                                    # writability is only tested, never exercised
        self.assertIn('tcp_tool=python3', pr.PROBE)
        self.assertIn('tcp_tool=bash', pr.PROBE)

    def test_a_bash_only_pod_with_nothing_writable_still_reports_a_closed_port_with_its_reason(self):
        import shutil
        server = socket.socket()
        server.bind(('127.0.0.1', 0))
        server.listen(1)
        port = server.getsockname()[1]
        tools = tempfile.mkdtemp()
        for tool in ('sh', 'bash', 'ip', 'grep', 'awk', 'head', 'sed', 'getent', 'cat', 'printf'):
            found = shutil.which(tool)
            if found and not os.path.exists(os.path.join(tools, tool)):
                os.symlink(found, os.path.join(tools, tool))
        env = dict(os.environ, PATH=tools, TMPDIR='/nonexistent')                 # no python3, no writable temporary directory
        def probe(target_port):
            out = subprocess.run(['sh', '-c', pr.PROBE, 'sh', '127.0.0.1', str(target_port)], capture_output=True, text=True, env=env, timeout=60).stdout
            return pr.parse(out)
        up = probe(port)
        self.assertEqual((up['tcp_tool'], up['tcp']), ('bash', 'ok'))              # an open port is `ok` even with nothing writable
        server.close()
        down = probe(port)
        self.assertEqual(down['tcp_tool'], 'bash')
        self.assertTrue(down['tcp'].startswith('fail') and down['tcp'][4:].strip())  # the shell's own reason is kept
        self.assertEqual(pr.classify(down), 'tcp')


import shutil


def tool_path(*tools):
    """A directory holding only the named tools (plus the basics the probe itself needs), to emulate a minimal container userland."""
    directory = tempfile.mkdtemp()
    for tool in set(tools) | {'sh', 'ip', 'grep', 'awk', 'head', 'sed', 'cat', 'printf', 'id', 'getent', 'tr'}:
        found = shutil.which(tool)
        if found and not os.path.exists(os.path.join(directory, tool)):
            os.symlink(found, os.path.join(directory, tool))
    return directory


def listener(reply=None, banner=None):
    """A real local TCP server. `reply` is sent after the 8-byte startup message; `banner` is sent on connect; neither means it just closes."""
    server = socket.socket()
    server.bind(('127.0.0.1', 0))
    server.listen(8)
    stop = threading.Event()

    def serve():
        server.settimeout(0.2)
        while not stop.is_set():
            try:
                connection, _ = server.accept()
            except (socket.timeout, OSError):
                continue
            try:
                if banner:
                    connection.sendall(banner)
                if reply is not None:
                    connection.settimeout(2)
                    connection.recv(8)
                    connection.sendall(reply)
            except OSError:
                pass
            finally:
                connection.close()
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return server, stop, thread


def probe_in(path, port, wrapper=()):
    env = dict(os.environ, PATH=path, TMPDIR='/nonexistent')
    out = subprocess.run(list(wrapper) + ['sh', '-c', pr.PROBE, 'sh', '127.0.0.1', str(port)], capture_output=True, text=True, env=env, timeout=90).stdout
    return pr.parse(out)


TOOLSETS = {'python3': ('python3',), 'bash-only': ('bash',), 'nc-only': ('nc',)}


class NonPostgresListenerTests(unittest.TestCase):
    """A reachable listener that is not PostgreSQL must never pass, whichever tool the pod happens to have."""
    def verdict(self, tools, **server_args):
        server, stop, thread = listener(**server_args)
        try:
            fields = probe_in(tool_path(*TOOLSETS[tools]), server.getsockname()[1])
        finally:
            stop.set(); thread.join(); server.close()
        return fields, pr.classify(fields)

    def test_an_http_banner_a_wrong_byte_silence_and_an_instant_close_never_pass(self):
        cases = {'wrong reply byte': dict(reply=b'X'), 'http banner': dict(banner=b'HTTP/1.1 400 Bad Request\r\n\r\n'),
                 'accepts then closes': dict(), 'accepts then stays silent': dict(reply=None)}
        for tools in TOOLSETS:
            for name, args in cases.items():
                with self.subTest(tools=tools, case=name):
                    fields, layer = self.verdict(tools, **args)
                    self.assertEqual(fields['tcp'], 'ok')                          # reachable...
                    self.assertIsNotNone(layer)                                    # ...and still not ready
                    self.assertIn(layer, ('postgres', 'postgres_unverified'))

    def test_a_postgres_server_answering_the_startup_message_passes_for_python_and_bash(self):
        for tools in ('python3', 'bash-only'):
            for reply in (b'S', b'N'):
                with self.subTest(tools=tools, reply=reply):
                    fields, layer = self.verdict(tools, reply=reply)
                    self.assertEqual((fields['tcp'], fields['pg'], layer), ('ok', 'ready', None))

    def test_the_nc_only_pod_is_ready_only_if_it_really_obtained_the_protocol_reply(self):
        fields, layer = self.verdict('nc-only', reply=b'N')
        self.assertEqual(fields['tcp_tool'], 'nc')
        self.assertIn(fields['pg'], ('ready', 'unverified'))                        # `unverified` is fail-closed; `ready` only with a real reply
        self.assertEqual(layer, None if fields['pg'] == 'ready' else 'postgres_unverified')
        fields, layer = self.verdict('nc-only', reply=b'X')
        self.assertNotEqual(layer, None)

    def test_a_closed_port_is_a_reasoned_failure_with_each_tool(self):
        server, stop, thread = listener()
        port = server.getsockname()[1]
        stop.set(); thread.join(); server.close()
        for tools in ('python3', 'bash-only'):
            fields = probe_in(tool_path(*TOOLSETS[tools]), port)
            with self.subTest(tools=tools):
                self.assertEqual(pr.classify(fields), 'tcp')
                self.assertTrue(fields['tcp'][4:].strip())                          # the tool's own reason is kept
        self.assertNotEqual(pr.classify(probe_in(tool_path('nc'), port)), None)     # nc names no reason: inconclusive, never a pass


class UnverifiedGateTests(unittest.TestCase):
    def test_tcp_only_is_not_readiness_in_the_classification_or_the_result(self):
        for pg in ('pg=unknown\n', 'pg=unverified\n', ''):
            fields = pr.parse('dns=ok\naddr=10.0.3.250\ntcp_tool=nc\ntcp=ok\n' + pg)
            self.assertEqual(pr.classify(fields), 'postgres_unverified', repr(pg))
        self.assertIsNone(pr.classify(pr.parse(OK)))
        self.assertEqual(pr.classify(pr.parse('dns=ok\naddr=1.2.3.4\ntcp=ok\npg=not_ready reply=b\'X\'\n')), 'postgres')

    def test_a_tcp_only_pod_does_not_decide_when_another_pod_can_ask_the_protocol_question(self):
        weak = 'dns=ok\naddr=10.0.3.250\ntcp_tool=nc\ntcp=ok\npg=unverified\n'
        result, runner = run(weak, OK)
        self.assertTrue(result['passed'])
        self.assertEqual(result['candidates_tried'][0]['layer'], 'postgres_unverified')
        self.assertEqual(sum(1 for a in runner.calls if 'exec' in a), 2)

    def test_when_no_pod_can_verify_the_protocol_the_check_fails_closed_and_says_what_it_did_verify(self):
        weak = 'dns=ok\naddr=10.0.3.250\ntcp_tool=nc\ntcp=ok\npg=unverified\n'
        result, _ = run(*([weak] * 6 + [OK]))
        self.assertEqual((result['passed'], result['layer']), (False, 'postgres_unverified'))
        self.assertEqual(result['verified'], {'tcp_connect': True, 'postgres_protocol_reply': False, 'authentication': False, 'query': False})
        self.assertIn('node_network_probe', result)                                # evidence only

    def test_a_pass_states_exactly_what_it_verified_and_no_more(self):
        result, _ = run(OK)
        self.assertTrue(result['passed'])
        self.assertEqual(result['verified'], {'tcp_connect': True, 'postgres_protocol_reply': True, 'authentication': False, 'query': False})

    def test_inconclusive_and_unverified_results_are_never_a_pass(self):
        outputs = ['dns=ok\naddr=1.2.3.4\ntcp=fail\n', 'dns=ok\naddr=1.2.3.4\ntcp=ok\n', 'dns=ok\naddr=1.2.3.4\ntcp=ok\npg=unknown\n',
                   'dns=unavailable\n', 'dns=ok\naddr=1.2.3.4\ntcp=unavailable\n', '']
        for output in outputs:
            result, _ = run(*([output] * 6))
            self.assertFalse(result['passed'], repr(output))


@unittest.skipUnless(os.path.exists('/usr/bin/sandbox-exec'), 'sandbox-exec is needed to deny file writes')
class ReadOnlyFilesystemTests(unittest.TestCase):
    """The probe under a profile that denies every file write except the device nodes, as a read-only container root does."""
    PROFILE = '(version 1)(allow default)(deny file-write*)(allow file-write* (subpath "/dev"))'

    def wrapper(self):
        wrapper = ['/usr/bin/sandbox-exec', '-p', self.PROFILE]
        try:                                                                       # prove the sandbox really denies writes before relying on it
            denied = subprocess.run(wrapper + ['sh', '-c', 'echo x > %s/denied 2>/dev/null && echo WROTE || echo DENIED' % tempfile.mkdtemp()],
                                    capture_output=True, text=True, timeout=30)
        except OSError:
            self.skipTest('sandbox-exec could not start')
        if 'DENIED' not in denied.stdout:
            self.skipTest('sandbox-exec did not deny writes here')
        return wrapper

    def test_the_probe_reports_a_listening_port_correctly_when_nothing_can_be_written(self):
        wrapper = self.wrapper()
        for tools in ('python3', 'bash-only', 'nc-only'):
            server, stop, thread = listener(reply=b'N')
            try:
                fields = probe_in(tool_path(*TOOLSETS[tools]), server.getsockname()[1], wrapper)
            finally:
                stop.set(); thread.join(); server.close()
            with self.subTest(tools=tools):
                self.assertEqual(fields.get('tcp'), 'ok')                          # the old bash branch printed a bare `fail` here
                self.assertIn(pr.classify(fields), (None, 'postgres_unverified'))

    def test_the_old_probe_shape_reports_a_listening_port_as_failed_under_the_same_restriction(self):
        """The failure mode, reproduced: an error file in the root filesystem breaks a bash-only probe even though the port is open."""
        wrapper = self.wrapper()
        old = pr.PROBE.replace('err=$(bash -c \'exec 3<>/dev/tcp/$0/$1\' "$addr" "$port" 2>&1) && echo "tcp=ok" || { echo "tcp=fail $(printf %s "$err" | head -c 160)"; exit 0; }',
                               'bash -c \'exec 3<>/dev/tcp/$0/$1\' "$addr" "$port" 2>/var/.probe-err && echo "tcp=ok" || { echo "tcp=fail $(head -c 160 /var/.probe-err)"; exit 0; }')
        self.assertNotEqual(old, pr.PROBE)
        server, stop, thread = listener(reply=b'N')
        try:
            port = server.getsockname()[1]
            env = dict(os.environ, PATH=tool_path('bash'))
            out = subprocess.run(wrapper + ['sh', '-c', old, 'sh', '127.0.0.1', str(port)], capture_output=True, text=True, env=env, timeout=90).stdout
            fields = pr.parse(out)
        finally:
            stop.set(); thread.join(); server.close()
        self.assertEqual((fields.get('tcp'), fields.get('pg')), ('fail', None))      # reachable, yet a bare `tcp=fail` with no reason
        self.assertTrue(pr.inconclusive(fields))                                     # which the new gate treats as inconclusive, not a verdict

    def test_the_probe_records_the_context_it_ran_in(self):
        wrapper = self.wrapper()
        server, stop, thread = listener(reply=b'N')
        try:
            fields = probe_in(tool_path('bash'), server.getsockname()[1], wrapper)
        finally:
            stop.set(); thread.join(); server.close()
        self.assertEqual(fields['probe_uid'], str(os.getuid()))
        self.assertIn(fields['tmp_writable'], ('yes', 'no'))
        self.assertIn('bash', fields['tools'].split(','))
        self.assertNotIn('python3', fields['tools'].split(','))


# What the retained records of chain 44874837951 say about the selected pod, and nothing the records do not say.
RETAINED_POD = ('istio-operator', 'istio-operator-576479977f-6rpkw')
RETAINED_NODE_POD = ('kube-system', 'cloud-controller-manager-hackathon-small-main-control-1')
RETAINED_PROBE_OUTPUT = 'probe_host=postgres.hackathon-small.sandbox.fixture.invalid\ndns_tool=getent\ndns=ok\naddr=10.0.3.250\nnet_route=10.0.3.250 via 169.254.1.1 dev eth0 src 10.42.0.12 uid 1337 \nnet_route=    cache \ntcp=fail\n'


class SelectedPodContextTests(unittest.TestCase):
    """Fixtures use only retained values: the pod, its non-mesh and non-host-network status, the route line that shows the in-container uid, and a bare
    `tcp=fail`. The container's tools, root filesystem and seccomp profile are NOT in the retained records, so no test assumes them."""
    def pods(self):
        def pod_row(namespace, name, host=False, containers=('c',)):
            return {'metadata': {'name': name, 'namespace': namespace, 'ownerReferences': []},
                    'spec': {'hostNetwork': host, 'containers': [{'name': c} for c in containers]},
                    'status': {'phase': 'Running', 'containerStatuses': [{'ready': True}]}}
        return json.dumps({'items': [pod_row('kube-system', 'rke2-coredns-x'), pod_row(*RETAINED_POD, containers=('istio-operator',)),
                                     pod_row(*RETAINED_NODE_POD, host=True)]})

    def test_the_selected_pod_is_the_first_non_mesh_candidate_and_the_node_probe_uses_the_host_network_pod(self):
        rows = pr.candidates(json.loads(self.pods()))
        self.assertEqual({r[:2] for r in rows}, {('kube-system', 'rke2-coredns-x'), RETAINED_POD})
        self.assertEqual([r[:2] for r in pr.candidates(json.loads(self.pods()), host_network=True)], [RETAINED_NODE_POD])

    def test_the_retained_output_of_the_selected_pod_is_inconclusive_and_the_record_keeps_the_uid_line(self):
        fields = pr.parse(RETAINED_PROBE_OUTPUT)
        self.assertEqual(pr.classify(fields), 'probe_unavailable')                  # a bare tcp=fail is no verdict
        self.assertTrue(pr.inconclusive(fields))
        self.assertIn('uid 1337', fields['net'][0])                                 # the in-container process ran as uid 1337, not root

    def test_a_chain_like_sequence_records_each_pod_and_never_passes_on_a_reasonless_failure(self):
        class Calls:
            def __init__(self):
                self.calls = []

            def __call__(self, argv, timeout):
                self.calls.append(argv)
                if 'get' in argv:
                    return types.SimpleNamespace(returncode=0, stdout=SelectedPodContextTests.pods(self_test), stderr='')
                if RETAINED_NODE_POD[1] in argv:
                    return types.SimpleNamespace(returncode=0, stdout=OK, stderr='')            # the host-network pod's probe passed in the chain
                return types.SimpleNamespace(returncode=0, stdout=RETAINED_PROBE_OUTPUT, stderr='')
        self_test = self
        runner = Calls()
        result = pr.check('postgres.hackathon-small.test', '5433', kubectl='kubectl', kubeconfig='kc', run=runner)
        self.assertFalse(result['passed'])
        self.assertEqual(result['layer'], 'probe_unavailable')
        self.assertTrue(all(t['inconclusive'] for t in result['candidates_tried']))
        self.assertEqual(result['inconclusive_pod_probes'], 2)
        self.assertTrue(result['node_network_probe']['passed'])                     # evidence only; the verdict stays failed
        execs = [a for a in runner.calls if 'exec' in a]
        self.assertEqual(execs[0][execs[0].index('-n') + 1], 'istio-operator')        # candidates sort by namespace, so this pod is tried first, as in the chain
        self.assertEqual(execs[0][execs[0].index('-c') + 1], 'istio-operator')        # exec targets the pod's first container, as the check does
        self.assertEqual(result['candidates_tried'][0]['pod'], '%s/%s' % RETAINED_POD)


class ScriptedRunner:
    """Each exec returns the next (returncode, stdout, stderr); `get pods` returns the pod list."""
    def __init__(self, results, pods=PODS):
        self.results, self.pods, self.calls = list(results), pods, []

    def __call__(self, argv, timeout):
        self.calls.append(argv)
        if 'get' in argv:
            return types.SimpleNamespace(returncode=0, stdout=self.pods, stderr='')
        rc, out, err = self.results.pop(0) if self.results else (0, '', '')
        return types.SimpleNamespace(returncode=rc, stdout=out, stderr=err)


def scripted(*results, pods=PODS):
    runner = ScriptedRunner(results, pods)
    return pr.check('postgres.x.test', '5433', kubectl='kubectl', kubeconfig='kc', run=runner), runner


class ExecExitTests(unittest.TestCase):
    PARTIAL = 'probe_host=postgres.x.test\nprobe_uid=1337\ntmp_writable=no\ntools=bash,ip,\ndns=ok\naddr=10.0.3.250\ntcp_tool=bash\ntcp=ok\npg=ready\n'

    def test_a_passing_looking_output_with_a_non_zero_exec_exit_is_never_a_pass(self):
        for rc in (1, 2, 124, 126, 127, 137, 143, 255):
            with self.subTest(returncode=rc):
                result, _ = scripted(*[(rc, self.PARTIAL, 'command terminated with exit code %d' % rc)] * 6)
                self.assertFalse(result['passed'])
                self.assertEqual(result['layer'], 'probe_unavailable')
                self.assertTrue(all(t['exec_failed'] and t['layer'] == 'probe_exec_failed' for t in result['candidates_tried']))
                self.assertEqual(result['candidates_tried'][0]['pg'], 'ready')       # the partial output is kept as evidence, not as an answer
                self.assertEqual(result['exec_failures'], len(result['candidates_tried']))

    def test_the_same_output_with_a_zero_exit_passes_so_only_the_exit_code_differs(self):
        result, _ = scripted((0, self.PARTIAL, ''))
        self.assertTrue(result['passed'])
        self.assertEqual(result['selected_pod'], 'a-ns/a')

    def test_a_failed_exec_in_the_first_pod_lets_the_next_pod_decide_and_the_failure_is_retained(self):
        result, runner = scripted((137, self.PARTIAL, 'Killed'), (0, self.PARTIAL, ''))
        self.assertTrue(result['passed'])
        self.assertEqual([t['pod'] for t in result['candidates_tried']], ['a-ns/a', 'kube-system/b'])
        self.assertEqual([e['pod'] for e in result['earlier_not_conclusive']], ['a-ns/a'])
        self.assertTrue(result['earlier_not_conclusive'][0]['exec_failed'])
        self.assertEqual(result['selected_pod'], 'kube-system/b')

    def test_a_pass_in_another_pod_does_not_erase_an_inconclusive_result_from_the_first(self):
        bare = 'probe_uid=1337\ntmp_writable=no\ntools=sh,ip,\ndns=ok\naddr=10.0.3.250\ntcp_tool=nc\ntcp=fail\n'
        result, _ = scripted((0, bare, ''), (0, self.PARTIAL, ''))
        self.assertTrue(result['passed'])
        first = result['candidates_tried'][0]
        self.assertEqual((first['pod'], first['layer'], first['inconclusive'], first['tcp_tool']), ('a-ns/a', 'probe_unavailable', True, 'nc'))
        self.assertEqual([e['pod'] for e in result['earlier_not_conclusive']], ['a-ns/a'])
        self.assertEqual(result['selected_pod'], 'kube-system/b')

    def test_every_candidates_context_is_retained_whatever_decided_the_outcome(self):
        weak = 'probe_uid=1337\ntmp_writable=no\ntools=sh,\ndns=ok\naddr=1.2.3.4\ntcp_tool=nc\ntcp=ok\npg=unverified\n'
        result, _ = scripted((0, weak, ''), (0, self.PARTIAL, ''))
        first, second = result['candidates_tried']
        self.assertEqual((first['container'], first['probe_uid'], first['tmp_writable'], first['tools'], first['tcp_tool'], first['pg']),
                         ('c', '1337', 'no', ['sh'], 'nc', 'unverified'))
        self.assertEqual((second['probe_uid'], second['tmp_writable'], second['tools'], second['tcp_tool']), ('1337', 'no', ['bash', 'ip'], 'bash'))
        self.assertEqual(result['probe_context'], {'uid': '1337', 'tmp_writable': 'no', 'tools': ['bash', 'ip'], 'tcp_tool': 'bash'})   # the selected pod's own

    def test_a_pass_states_its_scope_one_pod_and_nothing_more(self):
        result, _ = scripted((0, self.PARTIAL, ''))
        self.assertIn('one pod (a-ns/a) received the PostgreSQL protocol reply', result['scope'])
        for denied in ('authentication', 'a query', 'workload-wide connectivity'):
            self.assertIn(denied, result['scope'])
        self.assertEqual(result['verified'], {'tcp_connect': True, 'postgres_protocol_reply': True, 'authentication': False, 'query': False})

    def test_stderr_is_kept_as_one_redacted_line(self):
        result, _ = scripted((1, self.PARTIAL, 'error: password=Hunter2Hunter2 at /home/runner/x\nsecond line'), (0, self.PARTIAL, ''))
        line = result['candidates_tried'][0]['stderr_first_line']
        self.assertNotIn('Hunter2', line)
        self.assertNotIn('/home/runner', line)
        self.assertNotIn('second line', line)

    def test_the_node_network_probe_is_evidence_only_and_a_failed_exec_there_is_not_a_pass_either(self):
        fail = 'dns=ok\naddr=10.0.3.250\ntcp_tool=bash\ntcp=fail bash: connect: Connection refused\n'
        result, _ = scripted((0, fail, ''), (137, self.PARTIAL, 'Killed'))
        self.assertEqual((result['passed'], result['layer']), (False, 'tcp'))
        node = result['node_network_probe']
        self.assertFalse(node['passed'])                                           # its output looked like a pass, its exit did not
        self.assertTrue(node['candidates_tried'][0]['exec_failed'])

    def test_a_chain_like_sequence_with_a_failed_first_exec_and_a_late_pass_keeps_both(self):
        result, _ = scripted((1, 'dns=ok\naddr=1.2.3.4\ntcp=ok\npg=ready\n', 'error: unable to upgrade connection'), (0, self.PARTIAL, ''))
        self.assertTrue(result['passed'])
        self.assertEqual(len(result['candidates_tried']), 2)
        self.assertTrue(result['candidates_tried'][0]['exec_failed'])
        self.assertIn('not authentication', result['scope'])


if __name__ == '__main__':
    unittest.main()
