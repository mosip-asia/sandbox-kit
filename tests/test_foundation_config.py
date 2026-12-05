"""The foundation harness takes identity, names, domain and AMI from sandbox-kit.config.json."""
import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
import foundation_runner as runner
import foundation_support as support
import kit_environments

ORIGINAL = ('999900001111', 'ap-south-1', 'fixture-profile', 'fixture.invalid', 'mosip-asia', 'ami-00000000000000001')


def fork_config():
    config = kit_environments.load()
    config['aws'].update(account_id='111122223333', region='eu-west-1', state_bucket='fork-tfstate', profile='forkprofile')
    config['compute'] = {'ami_id': 'ami-0123456789abcdef0'}
    config['network']['availability_zones'] = ['eu-west-1a', 'eu-west-1b']
    config['dns'].pop('hosted_zone_id', None)  # a fork has its own zone
    for environment in config['environments'].values():
        environment.pop('dns_records', None)
        environment.pop('public_access', None)
    config['github']['repository'] = 'other-org/other-kit'
    config['dns'] = {'dns_suffix': 'labs.example.invalid'}
    config['shared_base']['id'] = 'forkbase'
    reference = next(env for env in config['environments'].values() if env['profile'] == 'rdi-reference')
    hackathon = next(env for env in config['environments'].values() if env['profile'] == 'hackathon')
    config['environments'] = {'fork-ref': reference, 'fork-hack': hackathon}
    return config


def plan(here, ami=None, tags=None):
    tags = tags or here['names']['identity_tags']
    def row(kind, **extra):
        after = dict({'tags_all': tags} if kind != 'aws_volume_attachment' else {}, **extra)
        return {'mode': 'managed', 'type': kind, 'change': {'actions': ['create'], 'after': after}}
    instance = dict(volume_tags=tags, ami=ami or here['ami_id'], associate_public_ip_address=False,
                    root_block_device=[{'encrypted': True}], metadata_options=[{'http_tokens': 'required'}])
    rows = [row('aws_instance', **instance) for _ in range(2)] + [row('aws_ebs_volume') for _ in range(3)]
    rows += [row('aws_volume_attachment') for _ in range(3)] + [row('aws_key_pair'), row('aws_security_group')]
    return {'resource_changes': rows}


class RegisteredIdentity(unittest.TestCase):
    def test_the_checked_in_config_registers_the_current_environment(self):
        here = runner.registered()
        self.assertEqual(here['id'], 'sandboxkit')
        self.assertEqual(here['scope']['account'], '999900001111')
        self.assertEqual(here['scope']['region'], 'ap-south-1')
        self.assertEqual(here['names']['foundation_hosts'], {'main': 'sandboxkit-main-1', 'support': 'sandboxkit-support-1'})
        self.assertEqual(here['shared']['access_host_name_tag'], 'sandboxkit-sandboxkit-wireguard')
        self.assertEqual((here['ami_id'], here['profile']), ('ami-00000000000000001', 'fixture-profile'))
        self.assertEqual(here['domain'], 'sandboxkit.sandbox.fixture.invalid')

    def test_a_different_fork_registers_its_own_values_only(self):
        with patch.object(runner, 'load_config', return_value=fork_config()):
            here = runner.registered()
        self.assertEqual(here['id'], 'fork-ref')
        self.assertEqual(here['scope']['bucket'], 'fork-tfstate')
        self.assertEqual(here['names']['foundation_hosts'], {'main': 'fork-ref-main-1', 'support': 'fork-ref-support-1'})
        self.assertEqual(here['shared']['access_host_name_tag'], 'sandboxkit-forkbase-wireguard')
        self.assertEqual((here['ami_id'], here['profile']), ('ami-0123456789abcdef0', 'forkprofile'))
        self.assertEqual(here['domain'], 'fork-ref.labs.example.invalid')
        text = str(here)
        for literal in ORIGINAL:
            self.assertNotIn(literal, text)

    def test_ownership_checks_follow_the_registered_environment(self):
        config = fork_config()
        with patch.object(runner, 'load_config', return_value=config):
            tags = runner.registered()['names']['identity_tags']
            rows = [{'Tags': [{'Key': k, 'Value': v} for k, v in tags.items()]}] * 2
            runner.verify_environment_instances(rows)
            original = kit_environments.reference_identity()['identity_tags']
            with self.assertRaises(ValueError):
                runner.verify_environment_instances([{'Tags': [{'Key': k, 'Value': v} for k, v in original.items()]}] * 2)

    def test_the_shared_access_host_must_belong_to_the_registered_shared_base(self):
        config = fork_config()
        access = {'State': {'Name': 'running'}, 'VpcId': 'vpc-1', 'PrivateIpAddress': '10.0.1.5',
                  'Tags': [{'Key': 'KitSharedBase', 'Value': 'forkbase'}, {'Key': 'KitRole', 'Value': 'wireguard'}]}
        inputs = {'foundation': {'vpc_id': 'vpc-1', 'vpn_cidr': '10.0.1.5/32'}}
        with patch.object(runner, 'load_config', return_value=config):
            runner.verify_private_source(inputs, [access])
            wrong = copy.deepcopy(access)
            wrong['Tags'][0]['Value'] = 'sandboxkit'
            with self.assertRaises(ValueError):
                runner.verify_private_source(inputs, [wrong])

    def test_machine_plan_checks_use_the_registered_tags_and_ami(self):
        config = fork_config()
        with patch.object(runner, 'load_config', return_value=config):
            here = runner.registered()
            self.assertEqual(len(runner.machine_changes(plan(here))), 10)
            with self.assertRaisesRegex(ValueError, 'Unexpected AMI'):
                runner.machine_changes(plan(here, ami='ami-00000000000000001'))
            original = kit_environments.identifiers('sandboxkit')['identity_tags']
            with self.assertRaisesRegex(ValueError, 'ownership tags'):
                runner.machine_changes(plan(here, tags=original))

    @unittest.skipUnless((KIT / '.github/workflows/sandbox-kit-foundation.yml').is_file(), 'maintainer workflow not shipped')
    def test_reviews_bind_the_config_and_the_code_that_derives_identity(self):
        names = runner.sources()
        self.assertIn('sandbox-kit.config.json', names)
        self.assertIn('scripts/implementation/kit_environments.py', names)


class HostScripts(unittest.TestCase):
    def config(self):
        return {'account': '111122223333', 'region': 'eu-west-1', 'instance_id': 'i-' + '1' * 17,
                'domain': 'fork-ref.labs.example.invalid',
                'volumes': {name: 'vol-' + str(i) * 17 for i, name in enumerate(['nfs', 'postgres', 'activemq'], 1)},
                'initialize_volume_ids': [], 'client_cidrs': ['10.0.3.0/24'], 'node_private_ip': '10.0.3.11',
                'nfs_uid': 1001, 'nfs_gid': 1001, 'nfs_mode': '0777'}

    def test_hosts_accept_any_well_formed_registered_scope(self):
        support.validate(self.config())
        support.check_scope('111122223333', 'eu-west-1')

    def test_hosts_reject_malformed_scope_and_layouts(self):
        for account, region in [('', 'eu-west-1'), ('1234', 'eu-west-1'), ('111122223333', ''), ('111122223333', 'EU WEST'), (None, None)]:
            with self.subTest(account=account, region=region), self.assertRaises(ValueError):
                support.check_scope(account, region)
        for change in [lambda c: c.update(account='x'), lambda c: c.update(domain='not a domain'), lambda c: c.update(domain='single'),
                       lambda c: c['volumes'].update(extra='vol-' + '4' * 17), lambda c: c['volumes'].pop('postgres'),
                       lambda c: c['volumes'].update(postgres=c['volumes']['nfs'])]:
            config = self.config()
            change(config)
            with self.subTest(config=config), self.assertRaises(ValueError):
                support.validate(config)

    def test_the_runner_requires_the_reference_layout_before_sending_it_to_a_host(self):
        source = (KIT / 'scripts/operations/foundation_runner.py').read_text()
        self.assertIn("set(cfg['volumes']) != {'nfs', 'postgres', 'activemq'}", source)


class NoForkLiterals(unittest.TestCase):
    MODULES = ('foundation_runner.py', 'foundation_support.py', 'foundation_rke2.py', 'foundation_probe.py', 'install_locked_os.py')
    # Documented product constants, not fork settings: the harness scope label stored in reviews and the lock,
    # the support host's exports file name, and the persistence probe's marker value.
    PRODUCT_CONSTANTS = ('sandboxkit-small-foundation-test', '/etc/exports.d/sandboxkit.exports', 'sandboxkit-foundation-v1')

    def test_no_fork_values_remain_outside_documented_product_constants(self):
        for name in self.MODULES:
            for number, line in enumerate((KIT / 'scripts/operations' / name).read_text().splitlines(), 1):
                for literal in ORIGINAL[:-1] + ('sandboxkit',):
                    if literal in line and not any(allowed in line for allowed in self.PRODUCT_CONSTANTS):
                        self.fail('%s:%d still carries %r: %s' % (name, number, literal, line.strip()))


class HostScriptCallers(unittest.TestCase):
    def test_every_caller_passes_the_registered_account_and_region(self):
        # The host scripts cannot read the config, so each launcher must hand them the registered values.
        found = 0
        for path in sorted((KIT / 'scripts/operations').glob('*.py')):
            for line in path.read_text().splitlines():
                if 'install_locked_os.py --manifest' in line or 'foundation_rke2.py --lock' in line:
                    found += 1
                    self.assertIn('--account', line, path.name)
                    self.assertIn('--region', line, path.name)
        self.assertEqual(found, 3)  # runner (OS and RKE2) and the reference/profile transport (OS)


if __name__ == '__main__':
    unittest.main()
