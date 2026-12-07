"""Selection transport refuses reference hosts and changed TLS inputs before SSH."""
import datetime
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import types
import subprocess
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import kit_environments as ke

DOMAIN = ke.environment('hackathon-small')['domain']
from profile_transport import preflight, sha, source_hashes, verify_ec2, Transport
from tests.test_profile_cluster import inventory


class ProfileTransport(unittest.TestCase):
    def test_both_host_copies_are_checked_against_the_review_before_execution(self):
        with tempfile.TemporaryDirectory() as folder:
            transport = Transport.__new__(Transport)
            transport.args = types.SimpleNamespace(work=Path(folder))
            operations = Path(folder) / 'operations'
            operations.mkdir()
            profile = operations / 'profile_host.py'
            reference = operations / 'reference_host.py'
            profile.write_bytes(b'profile helper')
            reference.write_bytes(b'reference helper')
            pd = hashlib.sha256(profile.read_bytes()).hexdigest()
            rd = hashlib.sha256(reference.read_bytes()).hexdigest()
            transport.review = {'source_hashes': {'scripts/operations/profile_host.py': pd,
                                                   'scripts/operations/reference_host.py': rd}}
            commands = []
            transport.copy = lambda *args: None
            transport.remote = lambda name, command: commands.append(command)
            transport.configure('node', 'rke2', {})
            self.assertIn(pd + ' /home/ubuntu/kit-reference/operations/profile_host.py', commands[0])
            self.assertIn(rd + ' /home/ubuntu/kit-reference/operations/reference_host.py', commands[0])
            self.assertLess(commands[0].index('sha256sum -c -'), commands[0].index('sudo /usr/bin/python3'))
            self.assertIn('--reference-helper-sha256 ' + rd, commands[0])
            check = commands[0].split(' && ', 1)[0].replace('/home/ubuntu/kit-reference', folder)
            self.assertEqual(subprocess.run(['bash', '-c', check]).returncode, 0)
            reference.write_bytes(b'stale reference helper')
            self.assertNotEqual(subprocess.run(['bash', '-c', check]).returncode, 0)
            reference.write_bytes(b'reference helper')
            profile.write_bytes(b'stale profile helper')
            self.assertNotEqual(subprocess.run(['bash', '-c', check]).returncode, 0)

    def test_public_applications_reach_the_listener_only_when_reviewed_and_selected(self):
        import profile_transport
        from unittest import mock
        hosts = {profile_transport.ENVIRONMENT + '-main-support-1': {'id': 'i-1', 'private_ip': '10.0.0.5'},
                 profile_transport.ENVIRONMENT + '-main-control-1': {'id': 'i-2', 'private_ip': '10.0.0.6'}}
        review = {'main_public_hosts': ['a.example.org'], 'public_applications': []}
        with mock.patch.object(profile_transport, 'selected_public_applications', return_value=[]):
            self.assertNotIn('public_applications', profile_transport.nginx_config(hosts, review))
        with mock.patch.object(profile_transport, 'selected_public_applications', return_value=['register-id', 'iam']):
            with self.assertRaisesRegex(ValueError, 'differ from the registered configuration'):
                profile_transport.nginx_config(hosts, review)
            review['public_applications'] = ['register-id', 'iam']
            self.assertEqual(profile_transport.nginx_config(hosts, review)['public_applications'], ['register-id', 'iam'])

    def test_the_route_helper_digest_is_passed_for_a_public_listener(self):
        with tempfile.TemporaryDirectory() as folder:
            transport = Transport.__new__(Transport)
            transport.args = types.SimpleNamespace(work=Path(folder))
            digest = 'a' * 64
            transport.review = {'source_hashes': {'scripts/operations/profile_host.py': digest, 'scripts/operations/reference_host.py': digest,
                                                   'scripts/operations/public_access_routes.py': 'b' * 64}}
            commands = []
            transport.copy = lambda *args: None
            transport.remote = lambda name, command: commands.append(command)
            transport.configure('support', 'nginx', {'public_applications': ['register-id', 'iam']})
            transport.configure('support', 'nginx', {})
            self.assertIn('--public-routes-sha256 ' + 'b' * 64, commands[0])
            self.assertNotIn('--public-routes-sha256', commands[1])

    def test_preflight_binds_two_hosts_and_main_tls(self):
        with tempfile.TemporaryDirectory() as folder:
            materials = Path(folder)
            (materials / 'tls').mkdir()
            for name in ('main.crt', 'main.key'):
                path = materials / 'tls' / name
                path.write_text(name)
                path.chmod(0o600)
            review = {'scope': 'hackathon-small-host-bootstrap', 'source_hashes': source_hashes(),
                      'lock_sha256': sha(KIT / 'upstream-lock.json'), 'phase': 'deploy',
                      'expires_at': (datetime.datetime.now(datetime.timezone.utc) +
                                     datetime.timedelta(hours=1)).isoformat(),
                      'material_hashes': {'tls/' + name: sha(materials / 'tls' / name)
                                          for name in ('main.crt', 'main.key')},
                      'vpc_id': 'vpc-' + '1'*8,
                      'initialize_volume_ids': [disk['volume_id'] for host in inventory()['hosts'].values()
                                                for disk in host['data_disks'].values()],
                      'main_public_hosts': ['api.hackathon-small.sandbox.fixture.invalid', 'iam.hackathon-small.sandbox.fixture.invalid'], 'public_applications': ['register-id', 'iam']}
            self.assertEqual(len(preflight(review, inventory(), materials)), 2)
            stale = dict(review, source_hashes=dict(review['source_hashes'], **{'scripts/operations/profile_host.py': '0' * 64}))
            with self.assertRaisesRegex(ValueError, 'source differs'):
                preflight(stale, inventory(), materials)
            review['material_hashes']['tls/main.key'] = '0'*64
            with self.assertRaisesRegex(ValueError, 'TLS material'):
                preflight(review, inventory(), materials)

    def review_with_materials(self, folder):
        materials = Path(folder)
        (materials / 'tls').mkdir()
        for name in ('main.crt', 'main.key'):
            path = materials / 'tls' / name
            path.write_text(name)
            path.chmod(0o600)
        review = {'scope': 'hackathon-small-host-bootstrap', 'source_hashes': source_hashes(),
                  'lock_sha256': sha(KIT / 'upstream-lock.json'), 'phase': 'deploy',
                  'expires_at': (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)).isoformat(),
                  'material_hashes': {'tls/' + name: sha(materials / 'tls' / name) for name in ('main.crt', 'main.key')},
                  'vpc_id': 'vpc-' + '1' * 8,
                  'initialize_volume_ids': [disk['volume_id'] for host in inventory()['hosts'].values()
                                            for disk in host['data_disks'].values()],
                  'main_public_hosts': ['api.hackathon-small.sandbox.fixture.invalid', 'iam.hackathon-small.sandbox.fixture.invalid'], 'public_applications': ['register-id', 'iam']}
        return review, materials

    def test_a_wrong_support_disk_layout_is_rejected_before_any_host_is_touched(self):
        support = next(name for name in inventory()['hosts'] if name.endswith('-main-support-1'))

        def with_disks(change):
            inv = inventory()
            change(inv['hosts'][support]['data_disks'])
            return inv
        cases = {
            'extra activemq disk': lambda disks: disks.update(activemq={'volume_id': 'vol-' + '5' * 17, 'size_gib': 30, 'encrypted': True, 'retained': True}),
            'postgres disk missing': lambda disks: disks.pop('postgres'),
            'nfs disk missing': lambda disks: disks.pop('nfs'),
            'unknown disk role': lambda disks: (disks.pop('postgres'), disks.update(scratch={'volume_id': 'vol-' + '6' * 17, 'size_gib': 64, 'encrypted': True, 'retained': True})),
            'both roles on one volume': lambda disks: disks['postgres'].update(volume_id=disks['nfs']['volume_id']),
            'unencrypted disk': lambda disks: disks['nfs'].update(encrypted=False),
        }
        with tempfile.TemporaryDirectory() as folder:
            review, materials = self.review_with_materials(folder)
            self.assertEqual(len(preflight(review, inventory(), materials)), 2)
            for name, change in cases.items():
                with self.subTest(name), self.assertRaises(ValueError):
                    preflight(review, with_disks(change), materials)

    def test_ec2_identity_blocks_foreign_owner(self):
        hosts = inventory()['hosts']
        instances = []
        volumes = []
        tags = [{'Key': key, 'Value': value} for key, value in {
            'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': 'hackathon-small-sandbox-kit',
            'KitEnvironment': 'hackathon-small'}.items()]
        for host in hosts.values():
            instances.append({'InstanceId': host['id'], 'PrivateIpAddress': host['private_ip'],
                              'VpcId': 'vpc-'+'1'*8, 'ImageId': 'ami-00000000000000001',
                              'State': {'Name': 'running'}, 'MetadataOptions': {'HttpTokens': 'required'},
                              'Tags': tags})
            for disk in host['data_disks'].values():
                volumes.append({'VolumeId': disk['volume_id'], 'Encrypted': True,
                                'Size': disk['size_gib'], 'Tags': tags,
                                'Attachments': [{'InstanceId': host['id'], 'State': 'attached'}]})
        verify_ec2(hosts, instances, volumes, 'vpc-'+'1'*8)
        instances[0]['Tags'] = []
        with self.assertRaisesRegex(ValueError, 'ownership'):
            verify_ec2(hosts, instances, volumes, 'vpc-'+'1'*8)
