"""Keep the small VPN journey hosts joined across review, DNS, NGINX and Istio."""
import json
import datetime as dt
from pathlib import Path
import re
import sys
import tarfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'scripts/operations'))


class JourneyRouteBindings(unittest.TestCase):
    def test_journey_hosts_are_reviewed_and_covered_by_managed_dns(self):
        import kit_environments as ke
        import hosts_review_runner as review

        domain = ke.environment('hackathon-small')['domain']
        reviewed = {label + '.' + domain for label in review.PUBLIC_LABELS}
        dns = set(ke.dns_record_names('hackathon-small', 'hackathon', domain))
        self.assertTrue({'admin.' + domain, 'prereg.' + domain, 'iam.' + domain} <= reviewed)
        self.assertIn('*.' + domain, dns)

    def test_main_nginx_sends_prereg_publicly_and_admin_iam_internally(self):
        from profile_host import nginx_configuration
        domain = 'hackathon-small.sandbox.fixture.invalid'
        config = {
            'account': '999900001111', 'region': 'ap-south-1', 'instance_id': 'i-' + '2' * 17,
            'private_ip': '10.30.1.2', 'environment': 'hackathon-small', 'domain': domain,
            'kind': 'mosip', 'node_ips': ['10.30.1.1'], 'control_ips': ['10.30.1.1'],
            'public_hosts': [label + '.' + domain for label in ('api', 'prereg', 'pmp', 'admin', 'iam')],
        }
        rendered = nginx_configuration(config)
        names = re.findall(r'(?m)^\s*server_name\s+([^;]+);', rendered)
        internal = next(value for value in names if 'iam.' + domain in value)
        public = next(value for value in names if 'prereg.' + domain in value)
        self.assertIn('iam.' + domain, internal)
        self.assertIn('admin.' + domain, internal)
        self.assertIn('prereg.' + domain, public)
        self.assertNotIn('admin.' + domain, public)
        self.assertNotIn('iam.' + domain, public)
        iam_route = rendered.split('server_name ' + internal + ';', 1)[1].split('\n    server{', 1)[0]
        self.assertIn('proxy_pass                      http://myInternalIngressUpstream;', iam_route)

    def test_platform_gateway_uses_reviewed_public_host_inputs(self):
        source = (KIT / 'terraform/modules/profile-platform/main.tf').read_text()
        for key in ('mosip-api-host', 'mosip-prereg-host', 'mosip-pmp-host', 'mosip-admin-host'):
            self.assertIn(key, source)
        self.assertIn('public_hosts      = local.main_public_hosts', source)
        gateway = (KIT / 'terraform/modules/istio-gateway/chart/templates/gateway-public.yaml').read_text()
        self.assertIn('toYaml .Values.gateway.public.hosts', gateway)

    def test_keycloak_iam_gateway_is_bound_to_reviewed_iam_host(self):
        import kit_environments as ke
        fixture = json.loads((KIT / 'terraform/modules/profile-external/test-fixtures/istio-addons-iam.json').read_text())
        domain = 'hackathon-small.sandbox.fixture.invalid'
        self.assertEqual(fixture['sets']['keycloakExternalHost'], 'iam.' + domain)
        lock = json.loads((KIT / 'upstream-lock.json').read_text())
        chart = next(row for row in lock['charts']
                     if any(use.get('release') == 'istio-addons-iam' for use in row.get('uses', [])))
        package = KIT / 'terraform/upstream/charts' / chart['cache_filename']
        with tarfile.open(package) as archive:
            template = archive.extractfile('istio-addons/templates/gateway.yaml').read().decode()
        self.assertIn('istio: ingressgateway-internal', template)
        self.assertIn('.Values.keycloakExternalHost', template)

    def test_all_journey_hosts_walk_review_nginx_istio_and_dns_together(self):
        import hosts_review_runner as review_runner
        import kit_environments as ke
        import profile_host
        import selection_template

        config = ke.load()
        environment = 'hackathon-small'
        domain = ke.environment(environment, config)['domain']
        expected = {label: label + '.' + domain for label in ('admin', 'prereg', 'iam')}
        artifacts = [{'path': selection_template.ARTIFACTS + 'rke2/install.sh', 'sha256': 'a' * 64,
                      'private': False}]
        _, files = selection_template.hosts_template(
            environment, b'-----BEGIN PRIVATE KEY----- ssh', b'-----BEGIN CERTIFICATE----- tls',
            b'-----BEGIN PRIVATE KEY----- tls', 'vpc-' + '1' * 17,
            [label + '.' + domain for label in review_runner.PUBLIC_LABELS], artifacts, 'b' * 40,
            dt.datetime(2026, 11, 20, tzinfo=dt.timezone.utc))
        reviewed = set(json.loads(files['host-review.json'])['main_public_hosts'])

        nginx = profile_host.nginx_configuration({
            'account': '999900001111', 'region': 'ap-south-1', 'instance_id': 'i-' + '2' * 17,
            'private_ip': '10.30.1.2', 'environment': environment, 'domain': domain,
            'kind': 'mosip', 'node_ips': ['10.30.1.1'], 'control_ips': ['10.30.1.1'],
            'public_hosts': sorted(reviewed),
        })
        nginx_servers = []
        for body in re.split(r'(?m)^\s*server\s*\{', nginx):
            server_names = re.findall(r'(?m)^\s*server_name\s+([^;]+);', body)
            if server_names:
                upstream = 'internal' if 'myInternalIngressUpstream' in body else 'public'
                nginx_servers.append((set(server_names[0].split()), upstream))

        routes = json.loads((KIT / 'tests/fixtures/journey-istio-routes.json').read_text())
        lock = json.loads((KIT / 'upstream-lock.json').read_text())
        mosip_dsf = (KIT / 'terraform/upstream/infra-mosip/Helmsman/dsf/mosip-platform-java21/mosip-dsf.yaml').read_text()
        external_dsf = (KIT / 'terraform/upstream/infra-external/Helmsman/dsf/mosip-platform-java21/external-dsf.yaml').read_text()
        gateway_public = (KIT / 'terraform/modules/istio-gateway/chart/templates/gateway-public.yaml').read_text()
        gateway_internal = (KIT / 'terraform/modules/istio-gateway/chart/templates/gateway-internal.yaml').read_text()
        platform_module = (KIT / 'terraform/modules/profile-platform/main.tf').read_text()
        for label, host in expected.items():
            with self.subTest(host=host):
                self.assertIn(host, reviewed, 'host missing from generated hosts review')
                server = next((upstream for names, upstream in nginx_servers if host in names), None)
                self.assertIsNotNone(server, 'host missing from generated Main NGINX server_name')
                route = routes[label]
                locked = next(row for row in lock['charts']
                              if any(use.get('release') == route['chart'] for use in row.get('uses', [])))
                self.assertEqual(locked['sha256'], route['chart_sha256'], 'Istio route fixture must match its locked chart')
                if label == 'admin':
                    self.assertIn('istio.hosts[0]: "admin.${domain_name}"', mosip_dsf)
                    self.assertIn('mosip-admin-host', platform_module)
                elif label == 'prereg':
                    self.assertIn('istio.host: "prereg.${domain_name}"', mosip_dsf)
                    self.assertIn('mosip-prereg-host', platform_module)
                else:
                    self.assertIn('keycloakExternalHost: "iam.${domain_name}"', external_dsf)
                self.assertEqual(route['gateway_host'].replace('${domain}', domain), host,
                                 'host missing from its Istio Gateway')
                selected_gateway = gateway_internal if route['gateway_selector'] == 'ingressgateway-internal' else gateway_public
                self.assertIn('istio: ' + route['gateway_selector'], selected_gateway)
                self.assertTrue(host in route['virtualservice_hosts'] or '*' in route['virtualservice_hosts'],
                                'host missing from its Istio VirtualService')
                dns = set(ke.dns_record_names(environment, 'hackathon', domain))
                self.assertTrue(host in dns or '*.' + domain in dns,
                                'host is neither explicitly recorded nor covered by the reviewed wildcard DNS record')
                expected_upstream = ('internal' if route['gateway_selector'] == 'ingressgateway-internal'
                                     else 'public')
                self.assertEqual(server, expected_upstream,
                                 'Main NGINX must send %s to the Istio ingress selected by its Gateway' % host)


if __name__ == '__main__':
    unittest.main()
