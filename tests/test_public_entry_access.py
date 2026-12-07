import base64
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import public_entry_access as access
import reference_cluster
from kit_environments import host_name, reference_identity


def inventory():
    """A valid full-reference inventory: eleven distinct hosts with the reviewed roles and private addresses."""
    hosts, number = {}, 0
    for group, (count, roles) in reference_cluster.GROUPS.items():
        for index in range(1, count + 1):
            number += 1
            hosts['%s-%s-%d' % (reference_identity()['id'], group, index)] = {
                'id': 'i-%017x' % number, 'private_ip': '10.0.1.%d' % (10 + number), 'roles': sorted(roles), 'public_ipv4': False,
                'security_group_ids': ['sg-0123456789abcdef0']}
    return {'hosts': hosts, 'vm_count': 11}


def host_key(seed):
    raw = hashlib.sha256(seed.encode()).digest() + b'ed25519-fixture'
    blob = base64.b64encode(raw).decode()
    return blob, 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')


class SupportHost(unittest.TestCase):
    def test_the_main_support_instance_is_taken_from_the_verified_inventory(self):
        data = inventory()
        name = host_name(reference_identity()['id'], 'main', 'support')
        self.assertEqual(access.support_host(data, reference_identity()['id']), {'support_id': data['hosts'][name]['id'], 'support_ip': data['hosts'][name]['private_ip'],
                                                     'support_security_group_ids': ['sg-0123456789abcdef0']})

    def test_the_hackathon_support_instance_is_taken_from_its_two_host_inventory(self):
        from tests.test_profile_cluster import inventory as selection_inventory
        import kit_environments
        data = selection_inventory()
        environment = 'hackathon-small'
        name = host_name(environment, 'main', 'support')
        data['hosts'][name]['security_group_ids'] = ['sg-0123456789abcdef0']
        got = access.support_host(data, environment)
        self.assertEqual((got['support_id'], got['support_ip']), (data['hosts'][name]['id'], data['hosts'][name]['private_ip']))
        self.assertEqual(kit_environments.public_identity()['id'], environment)

    def test_missing_or_invalid_retained_support_groups_are_refused(self):
        name = host_name(reference_identity()['id'], 'main', 'support')
        for groups in (None, [], ['bad'], ['sg-0123456789abcdef0', 'sg-0123456789abcdef0']):
            data = inventory()
            data['hosts'][name]['security_group_ids'] = groups
            with self.subTest(groups=groups), self.assertRaises(ValueError):
                access.support_host(data)

    def test_an_incomplete_or_public_inventory_is_refused(self):
        data = inventory()
        del data['hosts'][host_name(reference_identity()['id'], 'main', 'worker', 2)]
        with self.assertRaises(ValueError):
            access.support_host(data)
        data = inventory()
        data['hosts'][host_name(reference_identity()['id'], 'main', 'support')]['public_ipv4'] = True
        with self.assertRaises(ValueError):
            access.support_host(data)


class PinnedHostKey(unittest.TestCase):
    instance, address = 'i-0123456789abcdef0', '10.0.1.20'

    def scan(self, seed, address=None):
        blob, _ = host_key(seed)
        return ['%s ssh-ed25519 %s' % (address or self.address, blob)]

    def test_a_scanned_key_matching_the_authenticated_pin_is_accepted_under_the_instance_alias(self):
        blob, pin = host_key('good')
        text = access.pinned_known_hosts(self.instance, self.address, self.scan('good'), {self.instance: pin})
        self.assertEqual(text, '%s ssh-ed25519 %s\n' % (self.instance, blob))

    def test_a_different_key_is_refused(self):
        _, pin = host_key('good')
        with self.assertRaisesRegex(ValueError, 'does not match'):
            access.pinned_known_hosts(self.instance, self.address, self.scan('other'), {self.instance: pin})

    def test_a_key_scanned_from_another_address_is_refused(self):
        _, pin = host_key('good')
        with self.assertRaisesRegex(ValueError, 'does not match'):
            access.pinned_known_hosts(self.instance, self.address, self.scan('good', '10.0.1.99'), {self.instance: pin})

    def test_a_non_ed25519_or_empty_scan_is_refused(self):
        blob, pin = host_key('good')
        for lines in ([], ['%s ssh-rsa %s' % (self.address, blob)]):
            with self.subTest(lines=lines), self.assertRaisesRegex(ValueError, 'does not match'):
                access.pinned_known_hosts(self.instance, self.address, lines, {self.instance: pin})

    def test_a_missing_or_malformed_pin_is_refused_and_nothing_is_accepted_on_first_sight(self):
        _, pin = host_key('good')
        for pins in ({}, None, {'i-other': pin}, {self.instance: 'not-a-fingerprint'}):
            with self.subTest(pins=pins), self.assertRaises(ValueError):
                access.pinned_known_hosts(self.instance, self.address, self.scan('good'), pins)


class BindSsh(unittest.TestCase):
    def test_both_files_are_written_private_and_bound_by_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = {'bound_files': [{'path': '/b/in.json', 'sha256': 'x', 'private': True}]}
            binding = access.bind_ssh(stage, directory, '/b/', b'PRIVATE KEY', 'i-1 ssh-ed25519 AAAA\n')
            self.assertEqual(binding, {'key': '/b/' + access.KEY_NAME, 'known_hosts': '/b/' + access.KNOWN_HOSTS_NAME})
            self.assertEqual(stage['public_entry_ssh'], binding)
            rows = {row['path']: row for row in stage['bound_files']}
            self.assertEqual(set(rows), {'/b/in.json', binding['key'], binding['known_hosts']})
            for field, data in (('key', b'PRIVATE KEY'), ('known_hosts', b'i-1 ssh-ed25519 AAAA\n')):
                row, path = rows[binding[field]], Path(directory) / Path(binding[field]).name
                self.assertIs(row['private'], True)
                self.assertEqual(row['sha256'], hashlib.sha256(data).hexdigest())
                self.assertEqual(path.read_bytes(), data)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_missing_materials_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            for key, known in ((b'', 'x'), (b'k', '')):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    access.bind_ssh({'bound_files': []}, directory, '/b/', key, known)


if __name__ == '__main__':
    unittest.main()
