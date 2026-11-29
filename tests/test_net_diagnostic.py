"""The network diagnostic sends only literal read-only commands and concludes nothing."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import net_diagnostic as nd

HOSTS = {'control': '10.0.3.193', 'support': '10.0.3.229'}


class Recorder:
    def __init__(self):
        self.calls = []

    def __call__(self, role, command):
        nd.assert_read_only(command)
        self.calls.append((role, command))
        return 'rc=0\nok'


class CommandTests(unittest.TestCase):
    def test_every_command_of_both_checkpoints_is_read_only_and_names_a_valid_address(self):
        for checkpoint in ('hosts', 'platform'):
            items = nd.commands(checkpoint, HOSTS['control'], HOSTS['support'], 'postgres.example.org')
            labels = [label for label, _, _ in items]
            self.assertEqual(len(labels), len(set(labels)))
            for label, role, command in items:
                self.assertIn(role, ('control', 'support'))
                nd.assert_read_only(command)
        self.assertNotIn('platform-jobs', [l for l, _, _ in nd.commands('hosts', *HOSTS.values(), 'postgres.example.org')])
        self.assertIn('platform-jobs', [l for l, _, _ in nd.commands('platform', *HOSTS.values(), 'postgres.example.org')])

    def test_the_pod_network_is_probed_with_the_hosts_own_tools_in_a_pods_namespace(self):
        items = dict((l, c) for l, _, c in nd.commands('hosts', *HOSTS.values(), 'postgres.example.org'))
        command = items['control-pod-tcp-5433']
        self.assertIn('nsenter -t "$PID" -n', command)
        self.assertIn('inspectp', command)
        self.assertIn('/dev/tcp/10.0.3.229/5433', command)
        self.assertIn('istio-operator rke2-coredns', command)           # first present pod supplies the namespace
        self.assertIn('no pod namespace available', command)             # and its absence is reported, not guessed
        self.assertTrue({'control-host-tcp-5433', 'control-pod-tcp-22', 'control-pod-tcp-6443', 'control-pod-tcp-2049'} <= set(items))

    def sweep(self, pods, cap=None):
        """Run the sweep command in bash against stand-in tools. `pods` maps id -> (pid, namespace/name, network) or None."""
        import subprocess, tempfile, os, json
        items = dict((l, c) for l, _, c in nd.commands('platform', *HOSTS.values(), 'postgres.example.org'))
        command = items['control-pod-sweep-tcp-5433']
        if cap is not None:
            command = command.replace('head -%d' % nd.POD_SWEEP_CAP, 'head -%d' % cap).replace('-gt %d' % nd.POD_SWEEP_CAP, '-gt %d' % cap).replace('examined_cap=%d' % nd.POD_SWEEP_CAP, 'examined_cap=%d' % cap)
        with tempfile.TemporaryDirectory() as bin_dir:
            def tool(name, body):
                path = os.path.join(bin_dir, name)
                with open(path, 'w') as stream:
                    stream.write('#!/bin/bash\n' + body)
                os.chmod(path, 0o755)
            table = {k: (json.dumps({'info': {'pid': v[0]}, 'status': {'metadata': {'namespace': v[1].split('/')[0], 'name': v[1].split('/')[1]},
                                                                           'linux': {'namespaces': {'options': {'network': v[2]}}}}}) if v else 'not json')
                     for k, v in pods.items()}
            tool('sudo', 'exec "$@"\n')
            lines = ''.join('if [ "${@: -1}" = %s ]; then echo \'%s\'; exit 0; fi\n' % (k, v) for k, v in table.items())
            tool('crictl', 'if [ "$1" = pods ]; then printf "%s\\n" ' + ' '.join(pods) + '; exit 0; fi\n' + lines)
            # pid 99: the namespace cannot be entered; pid 14: it is entered and the connection is refused.
            tool('nsenter', 'export TPID=$2; [ "$2" = 99 ] && exit 1; shift 3; exec "$@"\n')
            tool('timeout', '[ "$TPID" = 14 ] && exit 1; exit 0\n')
            shadow = command.replace('/var/lib/rancher/rke2/bin/crictl --runtime-endpoint unix:///run/k3s/containerd/containerd.sock', os.path.join(bin_dir, 'crictl'))
            result = subprocess.run(['bash', '-c', shadow], capture_output=True, text=True, env={'PATH': bin_dir + ':/usr/bin:/bin'})
        summary = dict(pair.split('=') for pair in result.stdout.strip().splitlines()[-1].split()[1:])
        return result.stdout, summary

    def test_the_sweep_probes_pod_network_pods_skips_host_network_ones_and_reports_exact_counts(self):
        out, summary = self.sweep({'p1': (11, 'mosip/loader', 'POD'), 'p2': (12, 'kube-system/hostnet', 'NODE'), 'p3': (13, 'istio/ingress', 'POD')})
        self.assertIn('mosip/loader', out)
        self.assertIn('istio/ingress', out)
        self.assertNotIn('hostnet', out)
        self.assertEqual(summary, {'candidates': '3', 'examined_cap': '40', 'host_network': '1', 'inspect_failed': '0', 'executed': '2',
                                   'connected': '2', 'connect_failed': '0', 'exec_failed': '0', 'truncated': 'no'})

    def test_a_failed_namespace_entry_is_counted_apart_from_a_probe_that_ran_and_failed(self):
        out, summary = self.sweep({'p1': (11, 'mosip/loader', 'POD'), 'p2': (99, 'mosip/cannot-enter', 'POD'),
                                   'p3': (14, 'mosip/refused', 'POD'), 'p4': (15, 'mosip/also-fine', 'POD')})
        self.assertEqual((summary['executed'], summary['connected'], summary['connect_failed'], summary['exec_failed']), ('3', '2', '1', '1'))
        self.assertIn('mosip/cannot-enter exec_failed', out)
        self.assertIn('mosip/refused probe=fail rc=1', out)
        self.assertIn('mosip/loader probe=ok', out)
        # an execution failure is never counted as a successful or even attempted probe
        self.assertEqual(int(summary['executed']) + int(summary['exec_failed']), 4)

    def test_a_pod_that_cannot_be_inspected_is_counted_as_failed_never_silently_dropped(self):
        out, summary = self.sweep({'p1': (11, 'mosip/loader', 'POD'), 'p2': None})
        self.assertEqual((summary['candidates'], summary['executed'], summary['inspect_failed'], summary['truncated']), ('2', '1', '1', 'no'))

    def test_more_candidates_than_the_cap_are_reported_as_truncated_and_the_extra_pods_are_not_probed(self):
        pods = {'p%d' % i: (10 + i, 'ns/pod%d' % i, 'POD') for i in range(1, 6)}
        out, summary = self.sweep(pods, cap=3)
        self.assertEqual((summary['candidates'], summary['examined_cap'], summary['executed'], summary['truncated']), ('5', '3', '3', 'yes'))
        self.assertNotIn('ns/pod4', out)
        self.assertNotIn('ns/pod5', out)

    def test_nothing_in_the_sweep_claims_that_every_pod_was_tested(self):
        source = (KIT / 'scripts/operations/net_diagnostic.py').read_text()
        command = dict((l, c) for l, _, c in nd.commands('hosts', *HOSTS.values(), 'postgres.example.org'))['control-pod-sweep-tcp-5433']
        self.assertNotIn('every Ready', command)
        self.assertIn('truncated=', command)
        self.assertIn('candidates=', command)
        self.assertIn('exec_failed=', command)
        self.assertIn('connect_failed=', command)
        self.assertNotIn('every-pod', source)

    def test_the_firewall_tables_are_retained_in_full_never_truncated(self):
        items = dict((l, c) for l, _, c in nd.commands('hosts', *HOSTS.values(), 'postgres.example.org'))
        for label in ('control-firewall-iptables-full', 'support-firewall-iptables-full', 'control-firewall-nft-full', 'support-firewall-nft-full'):
            self.assertNotIn('head', items[label])
            self.assertNotIn('tail', items[label])
        self.assertIn('iptables-save -c', items['support-firewall-iptables-full'])      # with packet counters

    def test_no_extra_tool_is_needed_for_the_arp_and_conntrack_evidence_and_cat_reads_only_proc(self):
        items = dict((l, c) for l, _, c in nd.commands('hosts', *HOSTS.values(), 'postgres.example.org'))
        self.assertEqual(items['control-arp-stats'], 'cat /proc/net/stat/arp_cache')
        self.assertIn('iptables-legacy-save -c', items['support-firewall-iptables-legacy-full'])
        for bad in ('cat /etc/shadow', 'cat /proc/net/stat/arp_cache /etc/shadow; cat /root/x', 'cat'):
            with self.subTest(bad=bad), self.assertRaises(nd.DiagnosticRefused):
                nd.assert_read_only(bad)

    def test_a_line_that_looks_sensitive_is_removed_before_anything_is_retained(self):
        text = 'ok line\nPASSWORD=abc\nAuthorization: Bearer x\n-----BEGIN PRIVATE KEY-----\nfine'
        cleaned = nd.scrub(text)
        self.assertEqual(cleaned.split('\n').count('[line removed: looked sensitive]'), 3)
        self.assertIn('ok line', cleaned)
        self.assertIn('fine', cleaned)
        for word in ('abc', 'Bearer', 'PRIVATE'):
            self.assertNotIn(word, cleaned)

    def test_anything_that_could_change_state_is_refused(self):
        for bad in ('rm -rf /tmp/x', 'sudo systemctl restart postgresql@15-main', 'sudo iptables -A INPUT -j ACCEPT',
                    'echo x > /etc/hosts', 'ip neigh flush all', 'sudo nsenter -t 1 -n ip link set eth0 down',
                    'sudo /var/lib/rancher/rke2/bin/kubectl delete pod x', 'sudo /var/lib/rancher/rke2/bin/kubectl apply -f x',
                    'curl http://x', 'kill 1', 'timeout 5 bash -c "rm x"', 'echo ok; reboot'):
            with self.subTest(command=bad), self.assertRaises(nd.DiagnosticRefused):
                nd.assert_read_only(bad)

    def test_addresses_must_be_private_ipv4_inside_the_vpc_and_never_carry_shell_text(self):
        for bad in ('8.8.8.8', '::1', '10.0.3.1; rm -rf /', '10.1.0.1', 'host', ''):
            with self.subTest(address=bad), self.assertRaises(nd.DiagnosticRefused):
                nd.private_ip(bad)
        with self.assertRaises(nd.DiagnosticRefused):
            nd.commands('hosts', '10.0.3.1', '10.0.3.2', 'x; rm')
        with self.assertRaises(nd.DiagnosticRefused):
            nd.commands('observation', *HOSTS.values(), 'postgres.example.org')


class RunTests(unittest.TestCase):
    def test_the_counter_probe_reads_both_hosts_then_probes_once_then_reads_them_again(self):
        ssh = Recorder()
        result = nd.delta_probe(HOSTS['support'], ssh)
        self.assertEqual(len(ssh.calls), 4 * 2 * 2 + 1)                  # four snapshots on each of two hosts, twice, and one probe
        self.assertTrue(any('arp_cache' in c for _, c in ssh.calls))     # resolution failures and table-full counts, no extra tool
        self.assertEqual(sum('nsenter' in c for _, c in ssh.calls), 1)
        self.assertEqual(set(result), {'probe', 'before', 'after'})

    def test_the_series_samples_once_a_minute_for_thirty_minutes_without_sleeping_after_the_last_row(self):
        ssh, sleeps = Recorder(), []
        rows = nd.series(HOSTS['support'], ssh, sleep=sleeps.append, clock=lambda: __import__('datetime').datetime(2026, 11, 21, 12, 0))
        self.assertEqual((len(rows), len(sleeps), set(sleeps)), (30, 29, {60}))
        self.assertEqual(len(ssh.calls), 30 * 4)
        self.assertTrue(all(set(r) == {'time', 'index', 'host_tcp_5433', 'pod_tcp_5433', 'neigh_host', 'neigh_pod'} for r in rows))

    def test_the_mosip_checkpoint_is_read_only_has_no_series_and_adds_the_failure_window_reads(self):
        items = nd.commands('mosip', *HOSTS.values(), 'postgres.example.org')
        labels = [l for l, _, _ in items]
        for label in ('control-pod-sweep-tcp-5433', 'mosip-postgres-pods', 'mosip-pods-not-running', 'mosip-incomplete-jobs', 'mosip-recent-events'):
            self.assertIn(label, labels)
        for _, _, command in items:
            nd.assert_read_only(command)
        recorder = Recorder()
        result = nd.run('mosip', HOSTS, 'postgres.example.org', recorder, sleep=lambda s: None)
        self.assertNotIn('series', result)          # bounded: one pass, no thirty-minute series inside the failure window
        with self.assertRaises(nd.DiagnosticRefused):
            nd.commands('other', *HOSTS.values(), 'postgres.example.org')

    def test_the_mosip_evidence_is_retained_apart_from_the_applys_own_diagnostics(self):
        import chain_stage_interface as csi
        self.assertNotEqual(csi.evidence_prefix('hackathon-small', 'chain-1', 'mosip', 'net-diagnostics', 1),
                            csi.evidence_prefix('hackathon-small', 'chain-1', 'mosip', 'diagnostics', 1))

    def test_only_the_platform_checkpoint_has_a_series_and_the_output_is_raw_tables(self):
        host_ssh, platform_ssh = Recorder(), Recorder()
        hosts = nd.run('hosts', HOSTS, 'postgres.example.org', host_ssh, sleep=lambda s: None)
        platform = nd.run('platform', HOSTS, 'postgres.example.org', platform_ssh, count=3, sleep=lambda s: None)
        self.assertNotIn('series', hosts)
        self.assertEqual(len(platform['series']), 3)
        text = nd.render(platform)
        for label in ('tools-control', 'control-neigh-host', 'support-listener', 'delta-probe before', 'delta-probe after'):
            self.assertIn(label, text)
        self.assertNotIn('conclusion', text.lower())

    def test_a_host_key_that_is_not_the_authenticated_one_is_refused(self):
        def run(argv, **kwargs):
            if argv[0] == 'ssh-keyscan':
                return subprocess.CompletedProcess(argv, 0, stdout=b'10.0.3.193 ssh-ed25519 AAAA\n', stderr=b'')
            return subprocess.CompletedProcess(argv, 0, stdout=b'256 SHA256:other 10.0.3.193 (ED25519)\n', stderr=b'')
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(nd.subprocess, 'run', run):
            with self.assertRaises(nd.DiagnosticRefused):
                nd.pin_hosts({'control': '10.0.3.193'}, ['wanted'], directory)
            self.assertTrue((Path(directory) / 'known_hosts').exists() is False)
            known = nd.pin_hosts({'control': '10.0.3.193'}, ['other'], directory)
            self.assertIn('ssh-ed25519', known.read_text())

    def test_ssh_uses_the_kits_options_and_refuses_a_non_read_only_command_before_connecting(self):
        seen = []

        def run(argv, **kwargs):
            seen.append(argv)
            return subprocess.CompletedProcess(argv, 0, stdout=b'x', stderr=b'')
        with mock.patch.object(nd.subprocess, 'run', run):
            ssh = nd.make_ssh(HOSTS, Path('/k'), Path('/kh'))
            self.assertTrue(ssh('control', 'ip -4 route get 10.0.3.229').startswith('rc=0'))
            with self.assertRaises(nd.DiagnosticRefused):
                ssh('control', 'sudo systemctl restart rke2-server')
        self.assertEqual(len(seen), 1)
        for option in ('BatchMode=yes', 'StrictHostKeyChecking=yes', 'HostKeyAlgorithms=ssh-ed25519'):
            self.assertIn(option, seen[0])
        self.assertIn('ubuntu@10.0.3.193', seen[0])


LISTEN_OK = 'rc=0\nLISTEN 0      244          0.0.0.0:5433       0.0.0.0:*\nss-rc=0\nlocal-rc=0\nactive\nsvc-rc=0\n'


class ListenerTests(unittest.TestCase):
    def parse(self, text):
        return nd.parse_listener(text)

    def test_the_real_ss_format_is_parsed_including_ipv6_and_the_process_column(self):
        text = ('rc=0\nLISTEN 0      244          0.0.0.0:5433       0.0.0.0:*    users:(("postgres",pid=912,fd=5))\n'
                'LISTEN 0      244             [::]:5433          [::]:*\nss-rc=0\nlocal-rc=0\nactive\nsvc-rc=0\n')
        got = self.parse(text)
        self.assertEqual(got['listener']['status'], 'listening')
        self.assertEqual(got['listener']['entries'], [{'address': '0.0.0.0', 'port': 5433}, {'address': '[::]', 'port': 5433}])
        self.assertEqual((got['service']['state'], got['service']['consistent_with_rc'], got['local_connect']['rc']), ('active', True, 0))

    def test_inactive_is_not_active_and_every_service_state_is_read_exactly(self):
        for word, rc in (('inactive', 3), ('failed', 3), ('activating', 3), ('deactivating', 3), ('active', 0), ('unknown', 4)):
            got = self.parse('rc=%d\nss-rc=0\nlocal-rc=1\n%s\nsvc-rc=%d\n' % (rc, word, rc))
            self.assertEqual(got['service']['state'], word, word)
            self.assertEqual(got['service']['consistent_with_rc'], (word == 'active') == (rc == 0), word)
        trap = self.parse('rc=3\nss-rc=0\nlocal-rc=1\ninactive\nsvc-rc=3\n')
        self.assertNotEqual(trap['service']['state'], 'active')
        self.assertFalse(trap['service']['state'] == 'active')

    def test_a_word_that_is_not_a_systemd_state_is_unparseable_not_active(self):
        for body in ('not active at all', 'ACTIVE', 'activeinactive', 'active\ninactive', ''):
            got = self.parse('rc=0\nss-rc=0\nlocal-rc=0\n%s\nsvc-rc=0\n' % body)
            self.assertEqual(got['service']['state'], 'unparseable', repr(body))

    def test_an_absent_listener_is_told_apart_from_a_failed_command_and_from_garbage(self):
        absent = self.parse('rc=3\nss-rc=0\nlocal-rc=1\ninactive\nsvc-rc=3\n')
        self.assertEqual((absent['listener']['status'], absent['listener']['entries']), ('absent', []))
        failed = self.parse('rc=0\nss-rc=1\nlocal-rc=0\nactive\nsvc-rc=0\n\n[stderr]\nss: command error\n')
        self.assertEqual(failed['listener']['status'], 'command_failed')
        self.assertEqual((failed['stderr_present'], failed['stderr_first_line']), (True, 'ss: command error'))
        garbage = self.parse('rc=0\nthis is not ss output\nss-rc=0\nlocal-rc=0\nactive\nsvc-rc=0\n')
        self.assertEqual(garbage['listener']['status'], 'unparseable')
        self.assertEqual(garbage['listener']['unparsed_rows'], 1)
        wrong_port = self.parse('rc=0\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nss-rc=0\nlocal-rc=0\nactive\nsvc-rc=0\n')
        self.assertEqual(wrong_port['listener']['status'], 'unparseable')                    # a listener on another port is not the answer

    def test_missing_output_or_markers_is_unparseable_never_absent_or_inactive(self):
        for text in ('', None, 'rc=255\n', 'rc=255\n[stderr]\nssh: connect to host failed\n', 'rc=0\nLISTEN 0 244 0.0.0.0:5433 0.0.0.0:*\n'):
            got = self.parse(text)
            self.assertEqual(got['listener']['status'], 'unparseable', repr(text))
            self.assertEqual(got['service']['state'], 'unparseable', repr(text))
        ssh_failed = self.parse('rc=255\n[stderr]\nssh: connect to host failed\n')
        self.assertEqual(ssh_failed['ssh_rc'], 255)
        self.assertTrue(ssh_failed['stderr_present'])

    def test_the_command_prints_one_exit_status_marker_per_step_and_stays_read_only(self):
        command = next(c for l, r, c in nd.commands('mosip', *HOSTS.values(), 'postgres.example.org') if l == 'support-listener')
        for marker in ('echo ss-rc=$?', 'echo local-rc=$?', 'echo svc-rc=$?'):
            self.assertIn(marker, command)
        nd.assert_read_only(command)

    def test_the_binding_carries_the_exact_listener_and_service_state(self):
        result = BindingTests().result(**{'support-listener': 'rc=3\nss-rc=0\nlocal-rc=1\ninactive\nsvc-rc=3\n'})
        binding = nd.binding_evidence(result, HOSTS, 'postgres.e1.example.org')
        self.assertEqual((binding['support_listener']['listener']['status'], binding['support_listener']['service']['state']), ('absent', 'inactive'))


class BindingTests(unittest.TestCase):
    SWEEP = 'sweep candidates=12 examined_cap=40 host_network=3 inspect_failed=1 executed=8 connected=6 connect_failed=2 exec_failed=0 truncated=no'

    def result(self, **commands):
        base = {'control-getent-host': 'rc=0\n10.0.3.229 postgres.e1.example.org\n', 'control-host-tcp-5433': 'rc=0\nrc=0\n',
                'control-pod-tcp-5433': 'rc=0\npod=istio-operator pid=1\nrc=0\n', 'control-route-pod': 'rc=0\n10.0.3.229 via 10.0.3.1 dev eth0',
                'control-neigh-host': 'rc=0\n10.0.3.229 dev ens5 lladdr 02:aa:bb:cc:dd:ee REACHABLE', 'control-neigh-pod': 'rc=0\n',
                'support-listener': LISTEN_OK, 'control-pod-sweep-tcp-5433': 'rc=0\n' + self.SWEEP}
        base.update(commands)
        return {'checkpoint': 'mosip', 'started': '2026-11-21T10:00:00Z', 'ended': '2026-11-21T10:01:00Z', 'commands': base}

    def bind(self, **commands):
        return nd.binding_evidence(self.result(**commands), HOSTS, 'postgres.e1.example.org')

    def test_the_resolved_address_is_bound_to_the_support_host_of_this_inventory(self):
        good = self.bind()
        self.assertEqual((good['resolved_ips'], good['support_host_ip_from_inventory'], good['resolves_to_support_host']), (['10.0.3.229'], '10.0.3.229', True))
        moved = self.bind(**{'control-getent-host': 'rc=0\n10.0.3.77 postgres.e1.example.org\n'})
        self.assertFalse(moved['resolves_to_support_host'])
        self.assertEqual(moved['resolved_ips_other_than_support_host'], ['10.0.3.77'])
        both = self.bind(**{'control-getent-host': 'rc=0\n10.0.3.229 a\n10.0.3.77 b\n'})
        self.assertFalse(both['resolves_to_support_host'])                         # more than the support host is not a match
        none = self.bind(**{'control-getent-host': 'rc=2\n'})
        self.assertEqual((none['dns_answered'], none['resolves_to_support_host']), (False, False))

    def test_tcp_exit_codes_and_the_errno_the_shell_named_are_recorded_apart(self):
        refused = nd.parse_tcp('rc=0\n[stderr]\nbash: connect: Connection refused\nbash: /dev/tcp/10.0.3.229/5433: Connection refused\nrc=1\n')
        self.assertEqual((refused['probe_rc'], refused['errno']), (1, 'ECONNREFUSED'))
        timeout = nd.parse_tcp('rc=0\nrc=124\n')
        self.assertEqual((timeout['probe_rc'], timeout['errno']), (124, 'ETIMEDOUT'))
        unreachable = nd.parse_tcp('rc=0\nbash: connect: No route to host\nrc=1\n')
        self.assertEqual(unreachable['errno'], 'EHOSTUNREACH')
        ok = nd.parse_tcp('rc=0\nrc=0\n')
        self.assertEqual((ok['probe_rc'], ok['errno']), (0, None))
        self.assertEqual(nd.parse_tcp(None)['probe_rc'], None)

    def test_the_binding_states_that_no_cause_is_inferred_and_lists_what_could_not_be_collected(self):
        text = self.bind(**{'control-pod-tcp-5433': 'rc=0\nrc=1\nbash: connect: Connection refused\n', 'control-neigh-pod': ''})
        self.assertEqual(text['tcp_5433']['pod']['errno'], 'ECONNREFUSED')
        self.assertEqual(text['tcp_5433']['host']['probe_rc'], 0)
        self.assertIn('no cause is inferred', text['note'])
        self.assertIn('control-neigh-pod', text['not_collected'])
        self.assertEqual(text['support_listener']['listener']['status'], 'listening')

    def test_the_sweep_counts_are_structured_numbers(self):
        sweep = self.bind()['sweep']
        self.assertEqual(sweep, {'candidates': 12, 'examined_cap': 40, 'host_network': 3, 'inspect_failed': 1, 'executed': 8, 'connected': 6,
                                 'connect_failed': 2, 'exec_failed': 0, 'truncated': 'no'})
        self.assertIsNone(self.bind(**{'control-pod-sweep-tcp-5433': 'rc=0\nno marker'})['sweep'])

    def test_every_checkpoint_carries_the_binding_and_its_failure_cannot_cost_the_raw_tables(self):
        for checkpoint in ('hosts', 'platform', 'mosip'):
            result = nd.run(checkpoint, HOSTS, 'postgres.example.org', Recorder(), count=1, sleep=lambda s: None)
            self.assertEqual(result['binding']['checkpoint'], checkpoint)
            self.assertIn('ended', result)
        with mock.patch.object(nd, 'binding_evidence', side_effect=RuntimeError('boom')):
            result = nd.run('mosip', HOSTS, 'postgres.example.org', Recorder(), sleep=lambda s: None)
        self.assertEqual(result['binding'], {'schema': 1, 'error': 'binding_failed'})
        self.assertTrue(result['commands'])

    def test_the_stored_binding_is_redacted_and_bounded(self):
        import diag_safety
        raw = diag_safety.cap_json(self.bind(**{'control-neigh-host': 'rc=0\npassword=Hunter2Hunter2 10.0.3.229 /home/runner/work/x'}))
        self.assertNotIn(b'Hunter2', raw)
        self.assertNotIn(b'/home/runner', raw)
        self.assertLessEqual(len(raw), diag_safety.MAX_ARTIFACT_BYTES + 200)


if __name__ == '__main__':
    unittest.main()


class ContinuationGate(unittest.TestCase):
    """Found live (chain-45256486141, run 45415091345): the routing diagnostic after a failed journey ended `GateRefused`, so no routing evidence was retained. On a development
    continuation the chain's open authorization is the continuation's own; the diagnostic's gate never received it."""
    def run_main(self, environment):
        import chain_authorization_dispatch as dispatch
        import chain_gate
        seen = {}

        def authorize(*args, **kwargs):
            seen.update(kwargs)
            raise RuntimeError('stop after the gate')
        marker = {'authorization_id': 'chain-9', 'binding_store': object()}
        with tempfile.TemporaryDirectory() as folder, mock.patch.dict('os.environ', environment, clear=False), \
                mock.patch.object(dispatch, 'authorization_store', return_value=mock.Mock()), mock.patch.object(chain_gate, 'authorize', side_effect=authorize), \
                mock.patch.object(chain_gate, 'continuation_from_environment', side_effect=lambda store, env_id, env=None: marker if __import__('os').environ.get('KIT_CONTINUATION_AUTHORIZATION_ID') else None):
            with self.assertRaises(SystemExit):
                nd.main(['--environment', 'sandboxkit', '--chain-id', 'chain-123456', '--checkpoint', 'routing', '--hosts-attempt', '1', '--capacity-attempt', '1', '--work', folder])
        return seen, marker

    def test_a_development_continuation_hands_the_gate_its_authorization(self):
        seen, marker = self.run_main({'KIT_CONTINUATION_AUTHORIZATION_ID': 'chain-9'})
        self.assertIs(seen['continuation'], marker)

    def test_a_normal_run_passes_none_exactly_as_before(self):
        import os
        with mock.patch.dict('os.environ', {}, clear=False):
            os.environ.pop('KIT_CONTINUATION_AUTHORIZATION_ID', None)
            seen, _ = self.run_main({})
        self.assertIsNone(seen['continuation'])
