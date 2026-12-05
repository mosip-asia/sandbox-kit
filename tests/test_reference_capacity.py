"""Offline full-reference capacity/lifecycle boundaries; no AWS mutations."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/implementation'))
import kit_environments as ke

REFERENCE = ke.reference()['id']
from reference_capacity import validate_capacity, lifecycle, CapacityPlan, KIT, capacity_stage
from reference_runtime import digest
from reference_cluster import GROUPS


ZONE = 'ZEXAMPLE12345'
DOMAIN = 'sandboxkit.sandbox.fixture.invalid'
OWNED = {'zone_id': ZONE, 'names': {DOMAIN, '*.' + DOMAIN, 'iam-observ.' + DOMAIN, 'rancher.' + DOMAIN}}


def with_dns(plan, actions=('create',), names=None):
    value = copy.deepcopy(plan)
    for index, name in enumerate(sorted(names or OWNED['names'])):
        value['resource_changes'].append({'address': 'aws_route53_record.environment["%d"]' % index, 'type': 'aws_route53_record', 'mode': 'managed',
                                          'change': {'actions': list(actions), 'after': {'name': name, 'type': 'A', 'ttl': 60, 'zone_id': ZONE}}})
    return value


class ReferenceDns(unittest.TestCase):
    def setUp(self):
        patcher = patch('reference_capacity.dns_records', return_value=OWNED)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.plan = with_dns(CapacityTests().plan())
        self.addresses = [r['address'] for r in self.plan['resource_changes']]

    def test_the_four_configured_records_are_accepted_with_the_machines(self):
        validate_capacity(self.plan, self.addresses)

    def test_a_missing_extra_or_altered_record_is_refused(self):
        for label, edit in (('name', lambda r: r.update(name='other.sandbox.fixture.invalid')), ('zone', lambda r: r.update(zone_id='ZOTHER')),
                            ('ttl', lambda r: r.update(ttl=300)), ('type', lambda r: r.update(type='CNAME'))):
            bad = copy.deepcopy(self.plan)
            edit(bad['resource_changes'][-1]['change']['after'])
            with self.subTest(label), self.assertRaises(ValueError):
                validate_capacity(bad, self.addresses)
        short = copy.deepcopy(self.plan)
        short['resource_changes'].pop()
        with self.assertRaises(ValueError):
            validate_capacity(short, [r['address'] for r in short['resource_changes']])
        with patch('reference_capacity.dns_records', return_value=None), self.assertRaises(ValueError):
            validate_capacity(self.plan, self.addresses)


class CapacityTests(unittest.TestCase):
    def setUp(self):
        patcher = patch('reference_capacity.dns_records', return_value=None)  # these cases are for an environment without managed DNS
        patcher.start()
        self.addCleanup(patcher.stop)

    def plan(self):
        tags = {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': REFERENCE + '-sandbox-kit', 'KitEnvironment': REFERENCE}
        rows = []
        for kind, count in {'aws_instance': 11, 'aws_ebs_volume': 4, 'aws_volume_attachment': 4,
                            'aws_key_pair': 1, 'aws_security_group': 1}.items():
            for index in range(count):
                value = dict(tags=tags, volume_tags=tags, ami='ami-00000000000000001',
                    associate_public_ip_address=False, root_block_device=[{'encrypted': True}],
                    metadata_options=[{'http_tokens': 'required'}])
                rows.append(dict(address=f'{kind}.{index}', type=kind, mode='managed',
                                 change={'actions': ['create'], 'after': value}))
        return {'resource_changes': rows}

    def test_full_counts_and_security_reuse(self):
        plan = self.plan(); addresses = [r['address'] for r in plan['resource_changes']]
        validate_capacity(plan, addresses)
        for mutation in ('owner', 'delete', 'public', 'tag'):
            bad = copy.deepcopy(plan)
            if mutation == 'owner': bad['resource_changes'].pop()
            if mutation == 'delete': bad['resource_changes'][0]['change']['actions'] = ['delete']
            if mutation == 'public': bad['resource_changes'][0]['change']['after']['associate_public_ip_address'] = True
            if mutation == 'tag': bad['resource_changes'][0]['change']['after']['tags']['KitEnvironment'] = 'shared'
            with self.assertRaises(ValueError): validate_capacity(bad, addresses)

    def test_reapply_and_cleanup_require_distinct_review(self):
        plan = self.plan(); addresses = [r['address'] for r in plan['resource_changes']]
        with self.assertRaises(ValueError): validate_capacity(plan, addresses, reapply=True)
        with self.assertRaises(ValueError): validate_capacity(plan, addresses, disposal=True)
        for row in plan['resource_changes']: row['change']['actions'] = ['no-op']
        validate_capacity(plan, addresses, reapply=True)

    def test_binary_input_and_source_binding(self):
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            root.chmod(0o700)
            def put(name, data):
                path = root / name; path.write_bytes(data); path.chmod(0o600)
                return str(path), digest(data)
            plan = self.plan(); plan['variables'] = {}
            review = dict(approved=True, authorization_id='test', capacity_apply_allowed=True,
                          allowed_addresses=[r['address'] for r in plan['resource_changes']])
            for prefix, name, raw in [('tfvars','inputs.json',b'{}'),('plan','binary',b'plan'),
                                       ('plan_json','plan.json',json.dumps(plan).encode())]:
                review[prefix + '_path'], review[prefix + '_sha256'] = put(name, raw)
            files = [p for p in KIT.glob('terraform/**/*.tf')]
            files += [KIT/'upstream-lock.json', KIT/'terraform/layers/machines/.terraform.lock.hcl',
                      KIT/'sandbox-kit.config.json', KIT/'scripts/implementation/kit_environments.py',
                      *KIT.glob('scripts/operations/*.py'), KIT/'.github/workflows/sandbox-kit-reference-stages.yml']
            review['bound_files'] = [dict(path=str(p),sha256=digest(p.read_bytes()),private=False) for p in files]
            commands = Mock(environment=REFERENCE)
            commands.invoke.return_value = json.dumps(plan).encode()
            saved = CapacityPlan(commands, KIT/'terraform/layers/machines', review)
            saved.verify_binary('test')
            commands.invoke.return_value = b'{}'
            with self.assertRaises(ValueError): saved.verify_binary('test')
            review['tfvars_path'], review['tfvars_sha256'] = put('changed.json', b'{"configuration":{}}')
            with self.assertRaises(ValueError): saved.verify()
            review['tfvars_path'], review['tfvars_sha256'] = put('inputs.json', b'{}')
            review['bound_files'][0]['sha256'] = '0'*64
            with self.assertRaises(ValueError): saved.verify()

    def test_permission_failure_prevents_terraform_apply(self):
        from unittest.mock import Mock
        saved = Mock(); commands = Mock()
        commands.invoke.side_effect = RuntimeError('permission denied')
        with patch('reference_capacity.CapacityPlan', return_value=saved), \
             patch('reference_capacity.read_bound', return_value=b'{}'), \
             patch('reference_capacity.aws', return_value={'Reservations':[]}), \
             patch('reference_capacity.verify_private_source'):
            with self.assertRaises(RuntimeError):
                capacity_stage('deploy', {'plan_json_path':'reviewed.json','tfvars_path':'inputs.json',
                    'tfvars_sha256':'a'*64}, commands)
        saved.apply.assert_not_called()

    def lifecycle_fixture(self):
        hosts = {}; found = []; disks = {}
        for group, (count, roles) in GROUPS.items():
            for index in range(1, count + 1):
                number = len(hosts) + 1; identity = 'i-' + f'{number:017x}'
                name = f'{REFERENCE}-{group}-{index}'; ip = f'10.0.1.{number}'
                hosts[name] = dict(id=identity, private_ip=ip, public_ipv4=False, roles=list(roles))
                disks[identity] = [f'vol-{number}']
                found.append(dict(InstanceId=identity, PrivateIpAddress=ip, State={'Name': 'running'},
                    Tags=[{'Key': k, 'Value': v} for k,v in {'created-by-sandbox-kit':'true',
                        'sandbox-kit-environment':REFERENCE + '-sandbox-kit'}.items()],
                    BlockDeviceMappings=[{'Ebs': {'VolumeId': f'vol-{number}'}}]))
        review = dict(approved=True, authorization_id='test', action='pause',
                      capacity_lifecycle_authorized='pause', capacity_apply_allowed=False,
                      bound_files=[], inventory={'path':'inventory','sha256':'a'*64}, retained_volumes=disks)
        return review, {'hosts':hosts,'vm_count':11}, found

    def test_pause_resume_and_failure_stop_dependents(self):
        review, inventory, found = self.lifecycle_fixture()
        for action in ('pause', 'resume'):
            review['action'] = action
            review['capacity_lifecycle_authorized'] = action
            for row in found: row['State']['Name'] = 'running' if action == 'pause' else 'stopped'
            with patch('reference_capacity.read_bound', return_value=json.dumps(inventory).encode()), \
                 patch('reference_capacity.aws', side_effect=[{'Reservations':[{'Instances':found}]}] + [{}]*2) as aws:
                from unittest.mock import Mock
                commands = Mock()
                result = lifecycle(action, review, commands)
                self.assertFalse(result['data_recovery_accepted'])
                self.assertEqual(aws.call_count, 2 if action == 'pause' else 3)
                if action == 'resume':
                    support_ids = sorted(h['id'] for n,h in inventory['hosts'].items() if '-support-' in n)
                    self.assertEqual(list(aws.call_args_list[1].args[-2:]), support_ids)
        with patch('reference_capacity.read_bound', return_value=json.dumps(inventory).encode()), \
             patch('reference_capacity.aws', side_effect=[{'Reservations':[{'Instances':found}]}, RuntimeError('failed')]) as aws:
            with self.assertRaises(RuntimeError): lifecycle('resume', review, commands)
            self.assertEqual(aws.call_count, 2)

    def test_disk_or_owner_drift_blocks_mutation(self):
        review, inventory, found = self.lifecycle_fixture()
        for mutation in ('disk', 'owner'):
            changed = copy.deepcopy(found)
            if mutation == 'disk': changed[0]['BlockDeviceMappings'][0]['Ebs']['VolumeId'] = 'vol-other'
            else: changed[0]['Tags'] = []
            with patch('reference_capacity.read_bound', return_value=json.dumps(inventory).encode()), \
                 patch('reference_capacity.aws', return_value={'Reservations':[{'Instances':changed}]}) as aws:
                with self.assertRaises(ValueError): lifecycle('pause', review, None)
                self.assertEqual(aws.call_count, 1)
