"""Synthetic AWS observations for the closed public-entry checkpoint."""
import copy
import hashlib
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import Mock, patch
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from kit_environments import environment
from public_entry_verify import observe_prepared, verify_listener_dump, verify_prepared
from public_access_routes import render_public_servers

PUBLISHER = 'hackathon-small'      # selects public access in the synthetic configuration


def fixture():
    env, domain, vpc = 'example-rdi', 'example-rdi.sandbox.example.org', 'vpc-' + '1' * 17
    support, other = 'i-' + '1' * 17, 'i-' + '2' * 17
    entry, target = 'sg-' + '1' * 17, 'sg-' + '2' * 17
    subnets = ['subnet-' + '1' * 17, 'subnet-' + '2' * 17]
    name = 'sbk-public-' + hashlib.sha256(env.encode()).hexdigest()[:12]
    lb = 'arn:aws:elasticloadbalancing:ap-south-1:111122223333:loadbalancer/net/' + name + '/1234567890abcdef'
    tg = 'arn:aws:elasticloadbalancing:ap-south-1:111122223333:targetgroup/' + name + '/1234567890abcdef'
    tags = [{'Key': k, 'Value': v} for k, v in {'KitEnvironment': env, 'KitSharedBase': 'example-base',
            'KitProfile': 'rdi-reference', 'ManagedBy': 'mosip-sandbox-kit', 'created-by-sandbox-kit': 'true',
            'sandbox-kit-environment': env + '-sandbox-kit'}.items()]
    scope = {'environment': env, 'domain': domain, 'vpc_id': vpc, 'support_id': support, 'support_ip': '10.0.3.10',
             'entry_security_group_id': entry, 'target_security_group_id': target, 'load_balancer_arn': lb,
             'target_group_arn': tg, 'public_subnet_ids': subnets, 'host_ids': [support, other], 'shared_base': 'example-base',
             'account': '111122223333', 'region': 'ap-south-1', 'public_zone_id': 'Z1234567890ABC'}
    outbound = {'IpProtocol': 'tcp', 'FromPort': 8443, 'ToPort': 8443, 'IpRanges': [{'CidrIp': '10.0.3.10/32'}]}
    inbound = {'IpProtocol': 'tcp', 'FromPort': 8443, 'ToPort': 8443, 'UserIdGroupPairs': [{'GroupId': entry}]}
    snapshot = {
        'load_balancer': {'LoadBalancerArn': lb, 'LoadBalancerName': name, 'VpcId': vpc, 'Type': 'network',
                          'Scheme': 'internet-facing', 'IpAddressType': 'ipv4', 'State': {'Code': 'active'},
                          'SecurityGroups': [entry], 'AvailabilityZones': [{'SubnetId': item} for item in subnets]},
        'load_balancer_tags': tags,
        'load_balancer_attributes': [{'Key': 'load_balancing.cross_zone.enabled', 'Value': 'true'},
                                     {'Key': 'deletion_protection.enabled', 'Value': 'false'}],
        'listeners': [{'LoadBalancerArn': lb, 'Protocol': 'TCP', 'Port': 443,
                       'DefaultActions': [{'Type': 'forward', 'TargetGroupArn': tg}]}],
        'target_group': {'TargetGroupArn': tg, 'TargetGroupName': name, 'VpcId': vpc, 'TargetType': 'instance',
                         'Protocol': 'TCP', 'Port': 8443, 'HealthCheckEnabled': True, 'HealthCheckProtocol': 'TCP',
                         'HealthCheckPort': 'traffic-port'},
        'target_group_tags': tags,
        'target_health': [{'Target': {'Id': support, 'Port': 8443}, 'TargetHealth': {'State': 'healthy'}}],
        'security_groups': [{'GroupId': entry, 'GroupName': name + '-entry', 'VpcId': vpc, 'Tags': tags,
                             'IpPermissions': [], 'IpPermissionsEgress': [outbound]},
                            {'GroupId': target, 'GroupName': name + '-target', 'VpcId': vpc, 'Tags': tags,
                             'IpPermissions': [inbound], 'IpPermissionsEgress': []}],
        'entry_network_interfaces': [{'VpcId': vpc, 'SubnetId': subnet, 'InterfaceType': 'network_load_balancer',
                                      'Status': 'in-use', 'Description': 'ELB net/' + name + '/1234567890abcdef',
                                      'Groups': [{'GroupId': entry}]} for subnet in subnets],
        'target_network_interfaces': [{'VpcId': vpc, 'Status': 'in-use', 'PrivateIpAddress': '10.0.3.10',
                                       'Attachment': {'InstanceId': support}, 'Groups': [{'GroupId': target}]}],
        'instances': [{'InstanceId': support, 'VpcId': vpc, 'Tags': tags, 'State': {'Name': 'running'},
                       'PrivateIpAddress': '10.0.3.10', 'SecurityGroups': [{'GroupId': target}]},
                      {'InstanceId': other, 'VpcId': vpc, 'Tags': tags, 'State': {'Name': 'running'},
                       'PrivateIpAddress': '10.0.3.11', 'SecurityGroups': [{'GroupId': 'sg-' + '3' * 17}]}],
        'public_zone_id': scope['public_zone_id'], 'public_records': [],
    }
    return scope, snapshot


class PreparedEntry(unittest.TestCase):
    def test_the_live_support_interface_must_keep_exactly_the_retained_groups(self):
        scope, snapshot = fixture()
        baseline = 'sg-' + '4' * 17
        scope['support_security_group_ids'] = [baseline]
        snapshot['target_network_interfaces'][0]['Groups'].append({'GroupId': baseline})
        self.assertTrue(verify_prepared(snapshot, scope)['prepared_entry_verified'])
        snapshot['target_network_interfaces'][0]['Groups'].append({'GroupId': 'sg-' + '5' * 17})
        with self.assertRaises(ValueError):
            verify_prepared(snapshot, scope)
    def test_collector_checks_identity_and_rejects_incomplete_reads(self):
        scope, _ = fixture()
        calls = []

        def wrong_identity(service, action, *args):
            calls.append((service, action))
            return {'Account': scope['account'], 'Arn': 'arn:aws:iam::111122223333:user/other'}

        with self.assertRaisesRegex(ValueError, 'Unable to collect'):
            observe_prepared(scope, wrong_identity)
        self.assertEqual(calls, [('sts', 'get-caller-identity')])

        def truncated(service, action, *args):
            if service == 'sts':
                return {'Account': scope['account'], 'Arn': 'arn:aws:sts::' + scope['account'] +
                        ':assumed-role/sandboxkit-actions-env-' + scope['environment'] + '/test'}
            return {'NextMarker': 'not-all-results'}

        with self.assertRaisesRegex(ValueError, 'Unable to collect'):
            observe_prepared(scope, truncated)

    def test_closed_prepared_snapshot_is_not_authorization(self):
        scope, snapshot = fixture()
        self.assertEqual(verify_prepared(snapshot, scope), {'prepared_entry_verified': True, 'public_ingress': False,
                                                           'public_dns': False, 'apply_authorized': False})

    def test_drift_and_public_exposure_are_refused(self):
        for case in ('lb_group', 'lb_subnet', 'extra_listener', 'extra_forward_target', 'other_target', 'unhealthy', 'public_ingress', 'broad_egress',
                     'public_target', 'foreign_instance', 'other_host_group', 'extra_entry_interface', 'extra_target_interface',
                     'public_record', 'wrong_public_zone', 'wrong_account'):
            scope, snapshot = fixture()
            if case == 'lb_group':
                snapshot['load_balancer']['SecurityGroups'] = ['sg-' + 'f' * 17]
            elif case == 'lb_subnet':
                snapshot['load_balancer']['AvailabilityZones'].pop()
            elif case == 'extra_listener':
                snapshot['listeners'].append(copy.deepcopy(snapshot['listeners'][0]))
            elif case == 'extra_forward_target':
                snapshot['listeners'][0]['DefaultActions'][0]['ForwardConfig'] = {'TargetGroups': [
                    {'TargetGroupArn': scope['target_group_arn']}, {'TargetGroupArn': 'foreign'}]}
            elif case == 'other_target':
                snapshot['target_health'][0]['Target']['Id'] = scope['host_ids'][1]
            elif case == 'unhealthy':
                snapshot['target_health'][0]['TargetHealth']['State'] = 'unhealthy'
            elif case == 'public_ingress':
                snapshot['security_groups'][0]['IpPermissions'] = [{'IpProtocol': 'tcp', 'FromPort': 443, 'ToPort': 443, 'IpRanges': [{'CidrIp': '0.0.0.0/0'}]}]
            elif case == 'broad_egress':
                snapshot['security_groups'][0]['IpPermissionsEgress'][0]['IpRanges'][0]['CidrIp'] = '0.0.0.0/0'
            elif case == 'public_target':
                snapshot['instances'][1]['PublicIpAddress'] = '203.0.113.1'
            elif case == 'foreign_instance':
                snapshot['instances'][1]['Tags'] = []
            elif case == 'other_host_group':
                snapshot['instances'][1]['SecurityGroups'].append({'GroupId': scope['target_security_group_id']})
            elif case == 'extra_entry_interface':
                snapshot['entry_network_interfaces'].append(copy.deepcopy(snapshot['entry_network_interfaces'][0]))
            elif case == 'extra_target_interface':
                snapshot['target_network_interfaces'].append(copy.deepcopy(snapshot['target_network_interfaces'][0]))
            elif case == 'wrong_public_zone':
                snapshot['public_zone_id'] = 'Z9999999999ABC'
            elif case == 'wrong_account':
                scope['account'] = '999900001111'
            else:
                snapshot['public_records'].append({'Name': 'iam.' + scope['domain'] + '.', 'Type': 'A'})
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, 'differs from the reviewed AWS scope'):
                verify_prepared(snapshot, scope)


if __name__ == '__main__':
    unittest.main()


class PrivateClientVerification(unittest.TestCase):
    def test_requires_private_dns_and_successful_https_on_both_hosts(self):
        from unittest.mock import Mock
        from public_entry_verify import verify_private_client

        address = '10.0.3.10'
        domain = 'fixture-rdi.labs.example.invalid'
        resolve = Mock(return_value=[(None, None, None, None, (address, 443))])
        request = Mock(side_effect=lambda host, ip, path: 302 if path == '/api/login/start' else 200)
        self.assertEqual(verify_private_client(domain, address, resolve=resolve, request=request),
                         {'private_dns_verified': True, 'private_https_verified': True})
        self.assertEqual([call.args for call in request.call_args_list], [
            ('register.' + domain, address, '/'),
            ('register.' + domain, address, '/health'),
            ('register.' + domain, address, '/ready'),
            ('register.' + domain, address, '/api/login/start'),
            ('register.' + domain, address, '/models/ssd_mobilenetv1_model-weights_manifest.json'),
            ('iam.' + domain, address, '/auth/admin/master/console/'),
        ])
        request.side_effect = [200, 200, 200, 302, 200, 302]
        self.assertTrue(verify_private_client(domain, address, resolve=resolve, request=request)['private_https_verified'])
        request.side_effect = None
        request.reset_mock()
        resolve.return_value.append((None, None, None, None, ('203.0.113.10', 443)))
        with self.assertRaisesRegex(ValueError, 'DNS'):
            verify_private_client(domain, address, resolve=resolve, request=request)
        request.assert_not_called()
        resolve.return_value.pop()
        request.side_effect = [200, 200, 200, 302, 200, 404]
        with self.assertRaisesRegex(ValueError, 'HTTPS'):
            verify_private_client(domain, address, resolve=resolve, request=request)


class LiveListener(unittest.TestCase):
    """The live `nginx -T` dump must hold exactly the reviewed rendering, built here by the real route helper."""
    domain, address = 'example-rdi.sandbox.example.org', '10.0.1.20'

    def setUp(self):
        self.expected = render_public_servers(self.domain, self.address, ['register-id', 'iam'])

    def dump(self, public=None, private='    server {\n        listen 443 ssl;\n        server_name *.%s;\n    }\n', extra=''):
        public = self.expected if public is None else public
        return ('# configuration file /etc/nginx/nginx.conf:\nhttp {\n' + (private % self.domain if '%s' in private else private) +
                public + extra + '}\nstream { }\n')

    def test_the_reviewed_listener_alongside_the_private_one_passes_and_whitespace_is_ignored(self):
        result = verify_listener_dump(self.dump(), self.expected)
        self.assertTrue(result['public_listener_exact'])
        self.assertTrue(result['private_listener_present'])
        self.assertRegex(result['private_configuration_sha256'], '^[0-9a-f]{64}$')
        squeezed = ' '.join(self.expected.split())
        self.assertTrue(verify_listener_dump(self.dump(public=squeezed), self.expected)['public_listener_exact'])

    def test_a_missing_changed_or_duplicated_listener_is_refused(self):
        for label, public in (('missing', ''), ('duplicated', self.expected * 2),
                              ('another host', self.expected.replace('register.', 'admin.', 1)),
                              ('extra name', self.expected.replace('server_name iam.', 'server_name kibana. iam.', 1)),
                              ('default server accepts', self.expected.replace('ssl_reject_handshake on;', 'ssl_reject_handshake off;', 1))):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, 'exactly the reviewed public listener'):
                verify_listener_dump(self.dump(public=public), self.expected)

    def test_another_listener_on_the_isolated_port_or_a_missing_private_listener_is_refused(self):
        for extra in ('    server { listen 8443 ssl; server_name kibana.x; }\n', '    server { listen 0.0.0.0:8443; }\n'):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, 'isolated public port'):
                verify_listener_dump(self.dump(extra=extra), self.expected)
        with self.assertRaisesRegex(ValueError, 'private NGINX listener'):
            verify_listener_dump(self.dump(private='    server { listen 80; }\n'), self.expected)

    def test_an_unavailable_rendering_is_refused(self):
        for expected in ('', '   ', None):
            with self.subTest(expected=expected), self.assertRaisesRegex(ValueError, 'rendering is unavailable'):
                verify_listener_dump(self.dump(), expected)


class ListenerBindings(unittest.TestCase):
    def test_the_authenticated_instance_id_is_the_ssh_host_key_alias(self):
        import reference_capacity as capacity
        instance, address = 'i-' + '1' * 17, '10.0.3.10'
        binding = {'key': '/review/key', 'known_hosts': '/review/known'}
        rows = [{'path': path, 'sha256': 'a' * 64, 'private': True} for path in binding.values()]
        review = {'public_entry_scope': {'support_id': instance, 'support_ip': address}, 'public_entry_ssh': binding, 'bound_files': rows}
        expected = render_public_servers(environment(PUBLISHER)['domain'], address, ['register-id', 'iam'])
        dump = ('http { server { listen 443 ssl; } ' + expected + '}').encode()
        commands = SimpleNamespace(environment=PUBLISHER, invoke=Mock(side_effect=[b'200', b'200', b'401', b'200', b'404', dump]))
        with patch.object(capacity, 'read_bound'):
            self.assertTrue(capacity.verify_isolated_listener(review, commands)['isolated_listener_verified'])
        for call in commands.invoke.call_args_list:
            self.assertIn('HostKeyAlias=' + instance, call.args[1])
            self.assertIn('StrictHostKeyChecking=yes', call.args[1])

    def test_the_listener_can_be_checked_before_and_after_an_apply_on_one_executor(self):
        import reference_capacity as capacity
        binding = {'key': '/review/key', 'known_hosts': '/review/known'}
        review = {'public_entry_scope': {'support_id': 'i-' + '1' * 17, 'support_ip': '10.0.3.10'}, 'public_entry_ssh': binding,
                  'bound_files': [{'path': path, 'sha256': 'a' * 64, 'private': True} for path in binding.values()]}
        expected = render_public_servers(environment(PUBLISHER)['domain'], '10.0.3.10', ['register-id', 'iam'])
        dump = ('http { server { listen 443 ssl; } ' + expected + '}').encode()
        commands = SimpleNamespace(environment=PUBLISHER, invoke=Mock(side_effect=[b'200', b'200', b'401', b'200', b'404', dump] * 2))
        with patch.object(capacity, 'read_bound'):
            for _ in range(2):
                capacity.verify_isolated_listener(review, commands)
        phases = [call.args[0] for call in commands.invoke.call_args_list]
        self.assertEqual(len(phases), len(set(phases)))

    def test_the_deployed_listener_is_updated_without_touching_the_private_configuration(self):
        import reference_capacity as capacity
        binding = {'key': '/review/key', 'known_hosts': '/review/known'}
        review = {'public_entry_scope': {'support_id': 'i-' + '1' * 17, 'support_ip': '10.0.3.10'}, 'public_entry_ssh': binding,
                  'bound_files': [{'path': path, 'sha256': 'a' * 64, 'private': True} for path in binding.values()]}
        wanted = render_public_servers(environment(PUBLISHER)['domain'], '10.0.3.10', ['register-id', 'iam'])
        self.assertIn('proxy_http_version 1.1;', wanted)
        older = wanted.replace('            proxy_http_version 1.1;\n', '')
        layout = 'http {\n    server { listen 443 ssl; }\n\n%s\n}\n\nstream {\n}\n'
        with patch.object(capacity, 'read_bound'):
            commands = SimpleNamespace(environment=PUBLISHER, invoke=Mock(side_effect=[(layout % older).encode(), b'']))
            self.assertTrue(capacity.sync_isolated_listener(review, commands))
            self.assertEqual(commands.invoke.call_args.kwargs['input'].decode(), layout % wanted)
            self.assertIn('nginx -t', commands.invoke.call_args.args[1][-1])
            commands = SimpleNamespace(environment=PUBLISHER, invoke=Mock(return_value=(layout % wanted).encode()))
            self.assertFalse(capacity.sync_isolated_listener(review, commands))
            commands.invoke.assert_called_once()
            commands = SimpleNamespace(environment=PUBLISHER, invoke=Mock(return_value=b'http {\n}\n\nstream {\n}\n'))
            with self.assertRaisesRegex(ValueError, 'hosts stage'):
                capacity.sync_isolated_listener(review, commands)

    def test_a_host_bootstrapped_without_the_listener_gets_it_with_a_private_https_recheck(self):
        import reference_capacity as capacity
        binding = {'key': '/review/key', 'known_hosts': '/review/known'}
        review = {'public_entry_scope': {'support_id': 'i-' + '1' * 17, 'support_ip': '10.0.3.10'}, 'public_entry_ssh': binding,
                  'bound_files': [{'path': path, 'sha256': 'a' * 64, 'private': True} for path in binding.values()]}
        wanted = render_public_servers(environment(PUBLISHER)['domain'], '10.0.3.10', ['register-id', 'iam'])
        bare = 'http {\n    server_names_hash_bucket_size 128;\n    server { listen 443 ssl; }\n}\n\nstream {\n}\n'
        with patch.object(capacity, 'read_bound'):
            commands = SimpleNamespace(environment=PUBLISHER, invoke=Mock(side_effect=[bare.encode(), b'']))
            self.assertTrue(capacity.sync_isolated_listener(review, commands))
            written = commands.invoke.call_args.kwargs['input'].decode()
            self.assertIn('server_names_hash_bucket_size 512;', written)
            self.assertIn(wanted, written)
            script = commands.invoke.call_args.args[1][-1]
            self.assertIn('nginx -t', script)
            self.assertLess(script.index('systemctl reload nginx'), script.index('curl -sk'))
            self.assertIn('nginx.conf.kit-previous nginx.conf', script.split('curl -sk', 1)[1])
            self.assertIn('systemctl reload nginx ||', script)   # a failed reload restores the previous file too
            self.assertIn('for try in 1 2 3 4 5', script)         # a slow reload is retried before anything is restored
            commands = SimpleNamespace(environment=PUBLISHER, invoke=Mock(return_value=b'http {\n}\n\nstream {\n}\n'))
            with self.assertRaisesRegex(ValueError, 'pinned layout'):
                capacity.sync_isolated_listener(review, commands)

    def test_the_install_script_restores_the_previous_file_when_the_reload_or_the_private_check_fails(self):
        import reference_capacity as capacity
        import subprocess
        binding = {'key': '/review/key', 'known_hosts': '/review/known'}
        review = {'public_entry_scope': {'support_id': 'i-' + '1' * 17, 'support_ip': '10.0.3.10'}, 'public_entry_ssh': binding,
                  'bound_files': [{'path': path, 'sha256': 'a' * 64, 'private': True} for path in binding.values()]}
        bare = 'http {\n    server_names_hash_bucket_size 128;\n}\n\nstream {\n}\n'
        with patch.object(capacity, 'read_bound'):
            commands = SimpleNamespace(environment=PUBLISHER, invoke=Mock(side_effect=[bare.encode(), b'']))
            capacity.sync_isolated_listener(review, commands)
        script = commands.invoke.call_args.args[1][-1]
        for reload_rc, http_code, restored in (('0', '200', False), ('1', '200', True), ('0', '000', True)):
            with self.subTest(reload=reload_rc, http=http_code), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                nginx, tools = root / 'nginx', root / 'bin'
                nginx.mkdir(); tools.mkdir()
                (nginx / 'nginx.conf').write_text('previous')
                for name, body in (('sudo', 'exec "$@"'), ('nginx', 'exit 0'), ('sleep', 'exit 0'),
                                   ('systemctl', 'exit %s' % reload_rc if reload_rc != '0' else 'exit 0'),
                                   ('curl', 'printf %s' % http_code)):
                    tool = tools / name
                    tool.write_text('#!/bin/sh\n%s\n' % body)
                    tool.chmod(0o755)
                if reload_rc != '0':   # only the first reload fails; the restoring reload succeeds
                    (tools / 'systemctl').write_text('#!/bin/sh\nif [ ! -e %s/once ]; then touch %s/once; exit 1; fi; exit 0\n' % (root, root))
                run = subprocess.run(['bash', '-c', script.replace('/etc/nginx', str(nginx))], input=b'candidate',
                                     env={'PATH': str(tools) + ':/usr/bin:/bin', 'HOME': str(root)}, capture_output=True)
                self.assertEqual((nginx / 'nginx.conf').read_text(), 'previous' if restored else 'candidate')
                self.assertEqual(run.returncode != 0, restored)

    def test_the_names_must_resolve_privately_from_inside_the_vpc(self):
        import reference_capacity as capacity
        binding = {'key': '/review/key', 'known_hosts': '/review/known'}
        review = {'public_entry_scope': {'support_id': 'i-' + '1' * 17, 'support_ip': '10.0.3.10'}, 'public_entry_ssh': binding,
                  'bound_files': [{'path': path, 'sha256': 'a' * 64, 'private': True} for path in binding.values()]}
        with patch.object(capacity, 'read_bound'):
            good = SimpleNamespace(environment=PUBLISHER, invoke=Mock(return_value=b'10.0.3.10 STREAM x\n10.0.3.10 DGRAM\n'))
            self.assertTrue(capacity.verify_private_name_resolution(review, good)['vpc_dns_resolves_privately'])
            wrong = SimpleNamespace(environment=PUBLISHER, invoke=Mock(return_value=b'3.4.5.6 STREAM x\n'))
            with self.assertRaisesRegex(ValueError, 'inside the VPC'):
                capacity.verify_private_name_resolution(review, wrong, attempts=2, sleep=lambda _: None)

    def test_the_publish_preflight_installs_the_listener_before_it_checks_the_prepared_entry(self):
        import reference_capacity as capacity
        order = []
        review = {'public_entry_action': 'publish', 'public_entry_scope': {'environment': PUBLISHER}}
        plan = Mock(verify_binary=Mock(return_value={}))
        with patch.object(capacity, 'PublicEntryPlan', return_value=plan), \
                patch.object(capacity, 'sync_isolated_listener', side_effect=lambda *a: order.append('listener') or True), \
                patch.object(capacity, 'verify_live_publication_target', side_effect=lambda *a: order.append('entry') or {}), \
                patch.object(capacity, 'verify_publication_register_image', side_effect=lambda *a: order.append('image') or {}), \
                patch.object(capacity, 'verify_isolated_listener', side_effect=lambda *a: order.append('check') or {}):
            capacity.capacity_stage('verify', review, SimpleNamespace(environment=PUBLISHER))
        self.assertEqual(order, ['listener', 'entry', 'image', 'check'])

    def test_missing_extra_unbound_and_tampered_ssh_material_is_refused(self):
        import reference_capacity as capacity
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            root.chmod(0o700)
            key, known = root / 'key', root / 'known'
            for path in (key, known):
                path.write_bytes(b'original')
                path.chmod(0o600)
            rows = [{'path': str(p), 'sha256': hashlib.sha256(p.read_bytes()).hexdigest(), 'private': True} for p in (key, known)]
            base = {'public_entry_scope': {'support_id': 'i-' + '1' * 17, 'support_ip': '10.0.3.10'}, 'bound_files': rows}
            for binding in (None, {'key': str(key)}, {'key': str(key), 'known_hosts': str(known), 'extra': 'x'},
                            {'key': str(key), 'known_hosts': str(root / 'unbound')}):
                with self.subTest(binding=binding), self.assertRaises(ValueError):
                    capacity.verify_isolated_listener(dict(base, public_entry_ssh=binding), SimpleNamespace(environment=PUBLISHER, invoke=Mock()))
            key.write_bytes(b'tampered')
            with self.assertRaisesRegex(ValueError, 'changed after review'):
                capacity.verify_isolated_listener(dict(base, public_entry_ssh={'key': str(key), 'known_hosts': str(known)}),
                                                  SimpleNamespace(environment=PUBLISHER, invoke=Mock()))
