"""The routing checkpoint: read-only tables, per-host hop evidence, explicit gaps, nothing sensitive retained."""
import json
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import net_diagnostic as nd
import routing_findings as rf

DOMAIN = 'sandboxkit.sandbox.fixture.invalid'
NAME = 'postgres.' + DOMAIN
HOSTS = {'control': '10.0.3.193', 'support': '10.0.3.229'}
GATEWAYS = 'rc=0\nistio-system|public|{"istio":"ingressgateway"}|["*.%s"]\nistio-system|internal|{"istio":"ingressgateway-internal"}|["iam.%s"]' % (DOMAIN, DOMAIN)
VIRTUAL = ('rc=0\nkeycloak|keycloak|["iam.%s"]|["istio-system/internal"]|["keycloak.keycloak"]\n'
           'admin|admin-ui|["admin.%s"]|["istio-system/internal"]|["admin-ui.admin.svc.cluster.local"]' % (DOMAIN, DOMAIN))
SERVICES = ('rc=0\nkeycloak|keycloak|ClusterIP|10.43.1.1|[80]\nistio-system|istio-ingressgateway|LoadBalancer|10.43.2.2|[80,443]')
ENDPOINTS = 'rc=0\nkeycloak|keycloak|["keycloak-0"]|[]\nadmin|admin-ui||'
NGINX = ('rc=0\n12:        listen 10.0.3.229:443 ssl;\n13:        server_name iam.%s;\n14:        proxy_pass http://myInternalIngressUpstream;' % DOMAIN)
PODS = 'rc=0\nistio-ingressgateway-abc|Running|[true]\nistio-ingressgateway-internal-def|Running|[true]'


def outputs(**override):
    base = {'gateways': GATEWAYS, 'virtualservices': VIRTUAL, 'services': SERVICES, 'endpoints': ENDPOINTS,
            'ingress-pods': PODS, 'nginx-front': NGINX}
    base.update(override)
    return base


class Findings(unittest.TestCase):
    def host(self, label, **override):
        return rf.correlate(outputs(**override), DOMAIN)['hosts'][label + '.' + DOMAIN]

    def test_a_routed_host_with_a_ready_backend_has_no_missing_hop(self):
        row = self.host('iam')
        self.assertIsNone(row['first_hop_not_seen'])
        self.assertEqual(row['destinations'][0]['ready_endpoints'], 1)

    def test_a_host_the_front_nginx_does_not_name_is_reported_at_that_hop_first(self):
        row = self.host('admin')
        self.assertEqual(row['front_nginx_names_host'], False)
        self.assertEqual(row['first_hop_not_seen'], 'front_nginx_server_name')

    def test_a_host_with_no_virtualservice_is_reported_at_the_virtualservice_hop(self):
        row = self.host('prereg', nginx_front='rc=0\nserver_name prereg.%s;' % DOMAIN, **{'nginx-front': 'rc=0\nserver_name prereg.%s;' % DOMAIN})
        self.assertEqual(row['first_hop_not_seen'], 'virtualservice_host')

    def test_a_missing_backend_service_and_empty_endpoints_are_told_apart(self):
        names = outputs(**{'nginx-front': 'rc=0\nserver_name admin.%s;' % DOMAIN})
        row = rf.correlate(names, DOMAIN)['hosts']['admin.' + DOMAIN]
        self.assertEqual(row['first_hop_not_seen'], 'backend_service')       # admin-ui is not in the services table
        names['services'] += '\nadmin|admin-ui|ClusterIP|10.43.9.9|[80]'
        row = rf.correlate(names, DOMAIN)['hosts']['admin.' + DOMAIN]
        self.assertEqual(row['first_hop_not_seen'], 'ready_endpoints')       # present, with no ready address

    def test_an_unreadable_table_leaves_its_hops_unknown_never_absent(self):
        result = rf.correlate(outputs(gateways='rc=1\nerror: the server doesn\'t have a resource type'), DOMAIN)
        self.assertEqual(result['table_status']['gateways'], 'failed')
        self.assertEqual(result['hosts']['iam.' + DOMAIN]['first_hop_not_seen'], 'unknown_gateway_table_unreadable')
        result = rf.correlate(outputs(endpoints=None), DOMAIN)
        self.assertEqual(result['table_status']['endpoints'], 'not_collected')
        self.assertEqual(result['hosts']['iam.' + DOMAIN]['first_hop_not_seen'], 'unknown_endpoints_table_unreadable')

    def test_a_table_that_reached_the_row_cap_is_reported_as_truncated(self):
        rows = '\n'.join('ns%d|svc%d|ClusterIP|10.0.0.1|[80]' % (i, i) for i in range(rf.MAX_ROWS))
        self.assertEqual(rf.correlate(outputs(services='rc=0\n' + rows), DOMAIN)['table_status']['services'], 'truncated')

    def test_only_safe_names_are_carried_and_a_hostile_cell_is_dropped(self):
        hostile = 'rc=0\nkeycloak|keycloak|["iam.%s","token=abc SECRET;rm -rf /"]|[]|["keycloak.keycloak"]' % DOMAIN
        text = json.dumps(rf.correlate(outputs(virtualservices=hostile), DOMAIN))
        self.assertNotIn('SECRET', text)
        self.assertNotIn('rm -rf', text)

    def test_short_and_qualified_destination_names_resolve_in_the_virtualservice_namespace(self):
        self.assertEqual(rf._service_key('keycloak', 'keycloak'), ('keycloak', 'keycloak'))
        self.assertEqual(rf._service_key('admin-ui.admin.svc.cluster.local', 'x'), ('admin', 'admin-ui'))
        self.assertIsNone(rf._service_key('Bad_Name', 'x'))

    def test_connectivity_separates_a_refused_connect_from_a_probe_that_could_not_run(self):
        result = rf.connectivity({'a': 'rc=0\npod=istio-operator pid=9\nrc=0', 'b': 'rc=0\npod=istio-operator pid=9\nrc=1',
                                  'c': 'rc=0\nno pod namespace available', 'd': 'rc=0\nservice address unavailable'})
        self.assertEqual((result['a']['ran'], result['a']['tcp_connect']), (True, True))
        self.assertEqual((result['b']['ran'], result['b']['tcp_connect'], result['b']['exit_code']), (True, False, 1))
        self.assertEqual((result['c']['ran'], result['c']['pod_namespace_unavailable']), (False, True))
        self.assertEqual((result['d']['ran'], result['d']['service_address_unavailable'], result['d']['tcp_connect']), (False, True, None))


class Checkpoint(unittest.TestCase):
    def test_every_routing_command_is_a_literal_read_only_command(self):
        items = nd.commands('routing', HOSTS['control'], HOSTS['support'], NAME)
        self.assertEqual(len({label for label, _, _ in items}), len(items))
        for label, role, command in items:
            nd.assert_read_only(command)
            self.assertNotRegex(command, r'secrets?\b|configmaps?\b|\bexec\b|logs\b|-o (json|yaml)\b')   # no object bodies, no logs
        self.assertEqual({r for _, r, _ in items}, {'control', 'support'})

    def test_only_the_one_fixed_nginx_read_is_allowed_to_use_grep_with_sudo(self):
        nd.assert_read_only(nd.NGINX_FRONT)
        for other in ("sudo grep -r password /etc", "sudo grep -nE 'x' /etc/shadow", nd.NGINX_FRONT + ' /etc/sandbox-kit/tls/privkey.pem'):
            with self.assertRaises(nd.DiagnosticRefused):
                nd.assert_read_only(other)

    def test_the_routing_checkpoint_has_no_firewall_dump_delta_probe_or_series(self):
        calls = []
        def ssh(role, command):
            nd.assert_read_only(command)
            calls.append(command)
            return 'rc=0\n'
        result = nd.run('routing', HOSTS, NAME, ssh, sleep=lambda s: None)
        self.assertNotIn('series', result)
        self.assertNotIn('delta_probe', result)
        self.assertFalse(any('iptables' in c or 'nft ' in c for c in calls))

    def test_one_unreadable_table_costs_only_itself_and_is_reported(self):
        def ssh(role, command):
            if 'virtualservices' in command:
                raise TimeoutError('ssh timed out')
            return 'rc=0\n'
        result = nd.run('routing', HOSTS, NAME, ssh, sleep=lambda s: None)
        binding = result['binding']
        self.assertIn('routing-virtualservices', binding['not_collected'])
        self.assertEqual(binding['collection_errors'], {'routing-virtualservices': 'TimeoutError'})
        self.assertFalse(binding['pod_dns_resolution_tested'])
        self.assertIn('[not collected]', nd.render(result))

    def test_a_line_that_looks_sensitive_is_removed_before_it_can_be_retained(self):
        out = nd.scrub('12: server_name iam.example.org;\n13: ssl_certificate_key /etc/sandbox-kit/tls/privkey.pem; password=abc')
        self.assertNotIn('password=abc', out)
        self.assertIn('[line removed: looked sensitive]', out)

    def test_main_hosts_are_chosen_explicitly_and_observation_or_absent_hosts_are_never_used(self):
        inventory = {'hosts': {'e-observ-control-1': {'private_ip': '10.0.9.1'}, 'e-observ-support-1': {'private_ip': '10.0.9.2'},
                               'e-main-control-2': {'private_ip': '10.0.3.2'}, 'e-main-control-1': {'private_ip': '10.0.3.1'},
                               'e-main-support-1': {'private_ip': '10.0.3.9'}}}
        self.assertEqual(nd.main_host(inventory, 'control'), '10.0.3.1')
        self.assertEqual(nd.main_host(inventory, 'support'), '10.0.3.9')
        with self.assertRaises(nd.DiagnosticRefused):
            nd.main_host({'hosts': {'e-observ-control-1': {'private_ip': '10.0.9.1'}}}, 'control')

    def test_the_routing_evidence_is_retained_with_the_journey_stage_and_never_overwrites_another(self):
        import chain_stage_interface as csi
        routing = csi.evidence_prefix('sandboxkit', 'chain-1', 'vpn-journey', 'net-diagnostics', 1)
        for other in (('mosip', 'net-diagnostics'), ('mosip', 'diagnostics'), ('vpn-journey', 'diagnostics'), ('vpn-journey', 'journey')):
            self.assertNotEqual(routing, csi.evidence_prefix('sandboxkit', 'chain-1', other[0], other[1], 1))


class MainFlow(unittest.TestCase):
    def test_main_retains_routing_files_with_the_journey_stage_and_reports_counts_without_values(self):
        import io, tempfile, contextlib
        from unittest import mock
        inventory = json.dumps({'hosts': {'e-main-control-1': {'private_ip': '10.0.3.193'}, 'e-main-support-1': {'private_ip': '10.0.3.229'},
                                          'e-observ-control-1': {'private_ip': '10.0.9.1'}}}).encode()
        handoff = json.dumps({'domain': DOMAIN, 'authenticated_host_fingerprints': {'a': 'SHA256:abc'}}).encode()
        retained = {}
        def read(environment, chain_id, stage, action, attempt, name, store=None):
            return inventory if name == 'foundation-inventory.json' else handoff
        def retain(environment, chain_id, stage, action, attempt, work, names, store=None):
            retained.update(stage=stage, action=action, attempt=attempt, names=names,
                            files={n: Path(work, n).read_text() for n in names})
        secrets = mock.Mock()
        secrets.read.return_value = (b'KEY', 'v')
        state = mock.Mock()
        state.read.return_value = ({'deployment_generation': 'gen-1'}, None, None)
        def ssh(role, command):
            return 'rc=0\n'
        with tempfile.TemporaryDirectory() as work, mock.patch('chain_authorization_dispatch.authorization_store'), \
                mock.patch('chain_gate.authorize'), mock.patch('chain_stage_output.read', read), mock.patch('chain_stage_output.retain', retain), \
                mock.patch('chain_secret_store.ChainSecretStore', return_value=secrets), mock.patch('chain_state_store.ChainStateStore', return_value=state), \
                mock.patch.object(nd, 'pin_hosts', return_value='known'), mock.patch.object(nd, 'make_ssh', return_value=ssh), \
                mock.patch('kit_environments.load', return_value={}):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                nd.main(['--environment', 'sandboxkit', '--chain-id', 'chain-1', '--checkpoint', 'routing', '--hosts-attempt', '1',
                         '--capacity-attempt', '1', '--work', work])
        self.assertEqual((retained['stage'], retained['action'], retained['attempt']), ('vpn-journey', 'net-diagnostics', 1))
        self.assertEqual(retained['names'], ['routing-tables.txt', 'routing-findings.json'])
        findings = json.loads(retained['files']['routing-findings.json'])
        self.assertEqual(findings['checkpoint'], 'routing')
        self.assertIn('not_collected', json.loads(out.getvalue()))
        self.assertNotIn('10.0.', out.getvalue())


if __name__ == '__main__':
    unittest.main()
