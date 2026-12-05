"""Reference roles, template fidelity and private bootstrap boundaries."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
from reference_host import rke2_configuration, nginx_configuration, observ_nfs_configuration, sources, check_nginx_candidate
from foundation_rke2 import verified_artifacts
import reference_host


class ReferenceHost(unittest.TestCase):
    def test_nginx_failure_reports_only_fixed_categories(self):
        from types import SimpleNamespace
        for stderr, message in [('could not build server_names_hash; secret-value', 'server name hash capacity'),
                                ('unexpected secret-value', 'unclassified')]:
            with self.subTest(message=message), patch.object(reference_host.subprocess, 'run', return_value=SimpleNamespace(returncode=1, stderr=stderr)):
                with self.assertRaises(RuntimeError) as caught:
                    check_nginx_candidate('/tmp/candidate')
                self.assertIn(message, str(caught.exception))
                self.assertNotIn('secret-value', str(caught.exception))
        with patch.object(reference_host.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stderr='')):
            check_nginx_candidate('/tmp/candidate')

    def test_host_uses_upstream_manifest_without_manual_helper_pin(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / 'source-manifest.json'
            manifest.write_bytes(b'upstream templates')
            lock = root / 'lock.json'
            lock.write_text(json.dumps({'reference_host_bootstrap': {
                'source_manifest_sha256': hashlib.sha256(manifest.read_bytes()).hexdigest()}}))
            config = root / 'config.json'
            config.write_text('{}')
            args = ['reference_host.py', '--kind', 'rke2', '--configuration', str(config),
                    '--lock', str(lock), '--lock-sha256', hashlib.sha256(lock.read_bytes()).hexdigest(),
                    '--helper-sha256', hashlib.sha256(Path(reference_host.__file__).read_bytes()).hexdigest(),
                    '--source-directory', str(root)]
            with patch.object(sys, 'argv', args), patch.object(reference_host, 'SOURCE', root), \
                 patch.object(reference_host, 'validate_identity'), patch.object(reference_host, 'sources'), \
                 patch.object(reference_host, 'rke2_configuration'):
                reference_host.main()
                bad_args = list(args)
                bad_args[bad_args.index('--helper-sha256') + 1] = '0' * 64
                with patch.object(sys, 'argv', bad_args), self.assertRaisesRegex(ValueError, 'helper differs'):
                    reference_host.main()
                manifest.write_bytes(b'changed')
                with self.assertRaisesRegex(ValueError, 'dependency source manifest'):
                    reference_host.main()

    def node(self, role):
        group = 'control' if role in ['primary', 'control'] else role
        return {'account': '999900001111', 'region': 'ap-south-1', 'instance_id': 'i-' + '1' * 17,
                'private_ip': '10.30.1.10' if role == 'primary' else '10.30.1.11',
                'environment': 'sandboxkit', 'cluster': 'main', 'role': role,
                'node_name': 'sandboxkit-main-' + group + '-1', 'primary_ip': '10.30.1.10',
                'tls_sans': ['10.30.1.10', '10.30.1.20']}

    def test_all_roles_retain_upstream_kubelet_settings(self):
        templates = sources()
        for role in ['primary', 'control', 'etcd', 'worker']:
            config, kind = rke2_configuration(self.node(role), '1' * 64)
            self.assertEqual(config['kubelet-arg'], templates[role]['kubelet-arg'])
            self.assertIn('created-by-sandbox-kit=true', config['node-label'])
            self.assertIn('sandbox-kit-environment=sandboxkit-sandbox-kit', config['node-label'])
            if role != 'worker':
                self.assertEqual(config['disable'], templates[role]['disable'])
            self.assertEqual(kind, 'agent' if role == 'worker' else 'server')
            self.assertEqual('server' in config, role != 'primary')
        etcd, _ = rke2_configuration(self.node('etcd'), '1' * 64)
        self.assertTrue(etcd['disable-apiserver'])
        worker, _ = rke2_configuration(self.node('worker'), '1' * 64)
        for server_flag in ['disable-apiserver', 'disable', 'write-kubeconfig-mode']:
            self.assertNotIn(server_flag, worker)

    def test_initialized_etcd_bootstraps_locally_without_changing_roles(self):
        for role in ['primary', 'control', 'etcd', 'worker']:
            joining, kind = rke2_configuration(self.node(role), '1' * 64)
            retained, retained_kind = rke2_configuration(self.node(role), '1' * 64, initialized=True)
            self.assertEqual(kind, retained_kind)
            expected = dict(joining)
            if role == 'etcd':
                self.assertIn('server', expected)
                expected.pop('server')
                self.assertTrue(retained['disable-apiserver'])
            self.assertEqual(retained, expected)

    def test_cross_role_names_public_ips_and_wrong_primary_are_denied(self):
        for key, value in [('node_name', 'another-main-control-1'), ('private_ip', '1.1.1.1'),
                           ('primary_ip', '10.30.1.11'), ('tls_sans', ['1.1.1.1'])]:
            config = self.node('control')
            config[key] = value
            with self.assertRaises(ValueError):
                rke2_configuration(config, '1' * 64)

    def test_main_and_observability_nginx_keep_the_pinned_routes(self):
        config = {'account': '999900001111', 'region': 'ap-south-1', 'instance_id': 'i-' + '1' * 17,
                  'private_ip': '10.30.1.20', 'environment': 'sandboxkit', 'domain': 'sandboxkit.sandbox.fixture.invalid', 'kind': 'mosip',
                  'node_ips': ['10.30.1.10', '10.30.1.11'], 'control_ips': ['10.30.1.10'],
                  'public_hosts': ['api.sandboxkit.sandbox.fixture.invalid']}
        main = nginx_configuration(config)
        for port in [30080, 31080, 31432, 31616, 30900]:
            self.assertIn('10.30.1.11:' + str(port), main)
        self.assertIn('listen 10.30.1.20:443 ssl default', main)
        self.assertIn('esignet.sandboxkit.sandbox.fixture.invalid', main)
        self.assertIn('upstream kit_api_6443', main)
        # An upstream name ending in 'Upstream {' must not match 'stream {'.
        self.assertGreater(main.index('upstream kit_api_6443'), main.index('\nstream {'))
        self.assertGreater(main.index('upstream kit_api_9345'), main.index('\nstream {'))
        self.assertNotIn('<cluster-', main)
        config['kind'] = 'observation'
        observ = nginx_configuration(config)
        self.assertIn('myobservationserver', observ)
        for directive in ('proxy_connect_timeout 30;', 'proxy_read_timeout 1800;', 'proxy_send_timeout 1800;'):
            self.assertIn(directive, observ)
            self.assertNotIn(directive, main)
        self.assertIn('stream {', observ)
        self.assertEqual(observ.count('load_module /usr/lib/nginx/modules/ngx_stream_module.so;'), 1)
        self.assertEqual(main.count('load_module /usr/lib/nginx/modules/ngx_stream_module.so;'), 1)
        self.assertNotIn('<observation-', observ)

    def test_main_iam_is_served_by_the_internal_gateway_and_never_the_public_one(self):
        """Chain 45112880177: Main IAM answered 404 (token HTTP 404, realm HTTP 404). Keycloak's Gateway selects `ingressgateway-internal`; a host in the public
        server_name block is proxied to the public gateway's NodePort, which has no route for it. The selection profile already keeps iam and admin internal."""
        import re
        domain = 'sandboxkit.sandbox.fixture.invalid'
        config = {'account': '999900001111', 'region': 'ap-south-1', 'instance_id': 'i-' + '1' * 17, 'private_ip': '10.30.1.20', 'environment': 'sandboxkit',
                  'domain': domain, 'kind': 'mosip', 'node_ips': ['10.30.1.10', '10.30.1.11'], 'control_ips': ['10.30.1.10'],
                  'public_hosts': [label + '.' + domain for label in ('api', 'prereg', 'pmp', 'admin', 'iam')]}
        for hosts in (config['public_hosts'], ['api.' + domain]):                    # a list that (wrongly) names iam, and the reviewed reference list without it
            with self.subTest(hosts=hosts):
                rendered = nginx_configuration(dict(config, public_hosts=hosts))
                names = re.findall(r'(?m)^\s*server_name\s+([^;]+);', rendered)
                internal = next(value for value in names if 'iam.' + domain in value)
                public = next(value for value in names if 'api.' + domain in value)
                self.assertIn('iam.' + domain, internal)
                self.assertNotIn('iam.' + domain, public)
                self.assertIn('esignet.' + domain, public)
                for host in ('api', 'prereg'):
                    if host + '.' + domain in hosts:
                        self.assertIn(host + '.' + domain, public)
                        self.assertNotIn(host + '.' + domain, internal)
                # admin and pmp have Gateways selected by `ingressgateway-internal`: internal when the reviewed list names them, and never in the public block
                for host in ('admin', 'pmp'):
                    self.assertNotIn(host + '.' + domain, public)
                    self.assertEqual(host + '.' + domain in internal, host + '.' + domain in hosts)
                internal_block = rendered.split('server_name ' + internal + ';', 1)[1].split('\n    server{', 1)[0]
                self.assertIn('proxy_pass                      http://myInternalIngressUpstream;', internal_block)
                public_block = rendered.split('server_name ' + public + ';', 1)[1].split('\n    server{', 1)[0]
                self.assertIn('http://myPublicIngressUpstream', public_block)
                self.assertIn('listen 10.30.1.20:443 ssl default', rendered)
                self.assertNotIn('<cluster-', rendered)

    def test_the_admin_ui_is_proxied_to_the_internal_gateway_its_chart_binds_it_to(self):
        """Found live (chain-45256486141, journey on 24 Nov): `admin.<domain>` answered an empty 404 with no Envoy route on both candidate paths while prereg and iam were served.
        The reference configuration proxied it to the public gateway; the locked admin-ui chart binds its Gateway to `ingressgateway-internal`."""
        import re
        domain = 'sandboxkit.sandbox.fixture.invalid'
        config = {'account': '999900001111', 'region': 'ap-south-1', 'instance_id': 'i-' + '1' * 17, 'private_ip': '10.30.1.20', 'environment': 'sandboxkit',
                  'domain': domain, 'kind': 'mosip', 'node_ips': ['10.30.1.10'], 'control_ips': ['10.30.1.10'],
                  'public_hosts': [label + '.' + domain for label in ('api', 'prereg', 'admin', 'iam')]}
        rendered = nginx_configuration(config)
        def upstream_of(host):
            for block in rendered.split('server_name ')[1:]:
                names = block.split(';', 1)[0].split()
                if host in names:
                    return re.search(r'proxy_pass\s+http://(my\w+)', block)[1]
        self.assertEqual(upstream_of('admin.' + domain), 'myInternalIngressUpstream')
        self.assertEqual(upstream_of('iam.' + domain), 'myInternalIngressUpstream')
        for host in ('api', 'prereg', 'esignet'):
            self.assertEqual(upstream_of(host + '.' + domain), 'myPublicIngressUpstream', host)
        # every name appears in exactly one server_name block
        names = [name for block in re.findall(r'(?m)^\s*server_name\s+([^;]+);', rendered) for name in block.split()]
        self.assertEqual(len(names), len(set(names)))
        # a list that does not name admin is unchanged: the default (internal) server still takes an unnamed host
        without = nginx_configuration(dict(config, public_hosts=[label + '.' + domain for label in ('api', 'prereg')]))
        self.assertNotIn('admin.' + domain, without)

    def test_the_pmp_ui_is_proxied_to_the_internal_gateway_like_the_admin_ui(self):
        """The PMP UI has the admin UI's placement (public block) and Gateway (`ingressgateway-internal`). Its HTTP answer was never probed: a 404 is predicted, not observed."""
        import re
        domain = 'sandboxkit.sandbox.fixture.invalid'
        config = {'account': '999900001111', 'region': 'ap-south-1', 'instance_id': 'i-' + '1' * 17, 'private_ip': '10.30.1.20', 'environment': 'sandboxkit',
                  'domain': domain, 'kind': 'mosip', 'node_ips': ['10.30.1.10'], 'control_ips': ['10.30.1.10'],
                  'public_hosts': [label + '.' + domain for label in ('api', 'prereg', 'pmp', 'admin')]}
        rendered = nginx_configuration(config)
        for host, upstream in (('pmp', 'myInternalIngressUpstream'), ('admin', 'myInternalIngressUpstream'), ('api', 'myPublicIngressUpstream'), ('prereg', 'myPublicIngressUpstream')):
            blocks = [b for b in rendered.split('server_name ')[1:] if host + '.' + domain in b.split(';', 1)[0].split()]
            self.assertEqual(len(blocks), 1, host)
            self.assertEqual(re.search(r'proxy_pass\s+http://(my\w+)', blocks[0])[1], upstream, host)


    def test_the_observation_nginx_is_not_split_between_gateways(self):
        domain = 'sandboxkit.sandbox.fixture.invalid'
        config = {'account': '999900001111', 'region': 'ap-south-1', 'instance_id': 'i-' + '1' * 17, 'private_ip': '10.30.1.20', 'environment': 'sandboxkit',
                  'domain': domain, 'kind': 'observation', 'node_ips': ['10.30.1.10'], 'control_ips': ['10.30.1.10'],
                  'public_hosts': ['rancher.' + domain, 'iam-observ.' + domain]}
        rendered = nginx_configuration(config)
        self.assertIn('myobservationserver', rendered)
        self.assertNotIn('myInternalIngressUpstream', rendered)
        self.assertNotIn('myPublicIngressUpstream', rendered)

    def test_obs_nfs_cannot_initialize_another_disk_or_export_publicly(self):
        config = {'account': '999900001111', 'region': 'ap-south-1', 'instance_id': 'i-' + '1' * 17,
                  'private_ip': '10.30.1.20', 'environment': 'sandboxkit', 'domain': 'sandboxkit.sandbox.fixture.invalid', 'volume_id': 'vol-' + '1' * 17,
                  'initialize_volume_ids': ['vol-' + '1' * 17], 'client_cidrs': ['10.30.0.0/16']}
        self.assertEqual(observ_nfs_configuration(config)[0], config['volume_id'])
        for key, value in [('initialize_volume_ids', ['vol-' + '2' * 17]), ('client_cidrs', ['0.0.0.0/0'])]:
            bad = copy.deepcopy(config)
            bad[key] = value
            with self.assertRaises(ValueError):
                observ_nfs_configuration(bad)

    def test_shared_rke2_verifier_rejects_corrupted_payload(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            names = ['install.sh', 'sha256sum-amd64.txt', 'rke2.linux-amd64.tar.gz', 'rke2-images.linux-amd64.tar.zst']
            hashes = {}
            for name in names:
                content = ('fixture:' + name).encode()
                (root / name).write_bytes(content)
                hashes[name] = hashlib.sha256(content).hexdigest()
            lock = {'foundation_artifacts': [
                {'name': 'rke2', 'type': 'installer_source', 'version': 'v1.28.9+rke2r1', 'sha256': hashes['install.sh']},
                {'name': 'rke2', 'type': 'release_manifest', 'version': 'v1.28.9+rke2r1', 'sha256': hashes['sha256sum-amd64.txt'],
                 'payloads': [{'filename': name, 'sha256': hashes[name]} for name in names[2:]]}]}
            self.assertEqual(len(verified_artifacts(lock, root)[1]), 4)
            (root / names[-1]).write_bytes(b'corrupted fixture')
            with self.assertRaises(ValueError):
                verified_artifacts(lock, root)


# What the live cluster and the reviewed hosts stage actually held (chain-45256486141, 24 Nov 2026), kept as evidence the renderer is checked against.
#   selector: the Istio ingress gateway each host's deployed Gateway is bound to, from the retained cluster diagnostics (MOSIP attempt 10, routing/istio-routes.json).
#   public:   the reviewed public NGINX hosts of the hosts stage (retained host-review.json, `main_public_hosts`).
DEPLOYED_GATEWAY_SELECTOR = {'admin': 'ingressgateway-internal', 'pmp': 'ingressgateway-internal', 'regclient': 'ingressgateway-internal', 'iam': 'ingressgateway-internal',
                             'prereg': 'ingressgateway', 'api': 'ingressgateway', 'resident': 'ingressgateway'}
REVIEWED_PUBLIC_LABELS_AT_THE_RUN = ('admin', 'api', 'pmp', 'prereg')
KNOWN_UNRESOLVED = {'resident'}      # public Gateway, not in the reviewed public list: assessed separately, not changed here


class DeployedGatewaysAgreeWithTheRenderedNginx(unittest.TestCase):
    def upstream_of(self, rendered, host):
        """The upstream the rendered NGINX sends a host to: its named server block, else the default (internal) server."""
        import re
        for block in rendered.split('server_name ')[1:]:
            if host in block.split(';', 1)[0].split():
                return re.search(r'proxy_pass\s+http://(my\w+)', block)[1]
        return 'myInternalIngressUpstream'

    def render(self, labels):
        domain = 'sandboxkit.sandbox.fixture.invalid'
        config = {'account': '999900001111', 'region': 'ap-south-1', 'instance_id': 'i-' + '1' * 17, 'private_ip': '10.30.1.20', 'environment': 'sandboxkit',
                  'domain': domain, 'kind': 'mosip', 'node_ips': ['10.30.1.10'], 'control_ips': ['10.30.1.10'], 'public_hosts': [label + '.' + domain for label in labels]}
        return domain, nginx_configuration(config)

    def test_the_reviewed_list_in_the_code_is_the_one_the_real_run_used(self):
        import hosts_review_runner
        self.assertEqual(tuple(sorted(hosts_review_runner.REFERENCE_PUBLIC_LABELS)), REVIEWED_PUBLIC_LABELS_AT_THE_RUN)

    def test_every_host_reaches_the_ingress_gateway_its_own_gateway_is_bound_to(self):
        domain, rendered = self.render(REVIEWED_PUBLIC_LABELS_AT_THE_RUN)
        for label, selector in sorted(DEPLOYED_GATEWAY_SELECTOR.items()):
            expected = 'myInternalIngressUpstream' if selector == 'ingressgateway-internal' else 'myPublicIngressUpstream'
            actual = self.upstream_of(rendered, label + '.' + domain)
            with self.subTest(label):
                if label in KNOWN_UNRESOLVED:
                    self.assertNotEqual(actual, expected, label + ' agrees now: remove it from KNOWN_UNRESOLVED')
                else:
                    self.assertEqual(actual, expected)

    def test_the_old_placement_would_have_failed_for_both_admin_and_pmp(self):
        """The check has teeth: with admin and pmp in the public block (the placement of the run) both disagree with their deployed Gateways."""
        domain, rendered = self.render(REVIEWED_PUBLIC_LABELS_AT_THE_RUN)
        stale = rendered.replace('server_name iam.' + domain + ' admin.' + domain + ' pmp.' + domain + ';', 'server_name iam.' + domain + ';')
        self.assertNotEqual(stale, rendered)
        stale = stale.replace('server_name api.' + domain + ' prereg.' + domain + ' esignet.' + domain + ';', 'server_name api.' + domain + ' prereg.' + domain + ' admin.' + domain + ' pmp.' + domain + ' esignet.' + domain + ';')
        for label in ('admin', 'pmp'):
            self.assertEqual(self.upstream_of(stale, label + '.' + domain), 'myPublicIngressUpstream')
            self.assertEqual(DEPLOYED_GATEWAY_SELECTOR[label], 'ingressgateway-internal')


if __name__ == '__main__':
    unittest.main()
