"""Actual saved-plan destroy guard and dispatcher with fake AWS/cluster/executors."""
import copy
import datetime
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
from reference_runtime import Commands, SavedPlan, digest
from reference_cluster import GROUPS
from reference_stages import run_stages
from destroy_guard import DestroyBlocked, before_disposal
import with_guard
import kit_environments as ke

CONFIG = ke.load()
REFERENCE = ke.reference(CONFIG)['id']
NAMES = ke.identifiers(REFERENCE, CONFIG)
SCOPE = ke.operation_scope(REFERENCE, CONFIG)
SHARED = ke.shared_identifiers(CONFIG)['id']


class FakePlan(SavedPlan):
    # Only artifact/TF decoding is stubbed. The actual apply and live guard run.
    def verify_binary(self, phase):
        return {'resource_changes': []}


class DestroyGuard(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve(); self.root.chmod(0o700)
        self.env = patch.dict(os.environ, KIT_OPERATION_GUARD='environment/sandboxkit',
            KIT_OPERATION_LOCK=json.dumps({'bucket': 'mosip-sandbox-kit-tfstate-999900001111-ap-south-1', 'key': 'guards/environments/sandboxkit.lock',
                'etag': 'fake-etag', 'account': '999900001111', 'region': 'ap-south-1'}))
        self.env.start(); self.addCleanup(self.env.stop)
        self.calls, self.deleted = [], []
        self.fail, self.failure_layer, self.account, self.region = None, None, '999900001111', 'ap-south-1'
        hosts = {}
        for group, (count, roles) in GROUPS.items():
            for number in range(1, count + 1):
                index = len(hosts) + 1
                hosts[f'{REFERENCE}-{group}-{number}'] = {'id': f'i-{index:017x}', 'private_ip': f'10.0.3.{index}',
                    'roles': sorted(roles), 'public_ipv4': False}
        self.hosts = hosts
        self.instances = [{'InstanceId': h['id'], 'PrivateIpAddress': h['private_ip'], 'State': {'Name': 'running'},
            'Tags': [{'Key': k, 'Value': v} for k,v in {'KitEnvironment': REFERENCE,
             'created-by-sandbox-kit': 'true', 'KitSharedBase': SHARED,
             'sandbox-kit-environment': NAMES['label']}.items()]} for h in hosts.values()]
        self.gateway = {'InstanceId': 'i-shared', 'State': {'Name': 'running'},
            'Tags': [{'Key': 'KitSharedBase', 'Value': 'sandboxkit'}, {'Key': 'KitRole', 'Value': 'wireguard'}]}
        self.bound = []
        def put(name, raw, private=True):
            path = self.root / name; path.write_bytes(raw); path.chmod(0o600)
            record = {'path': str(path), 'sha256': digest(raw)}
            self.bound.append(dict(record, private=private)); return record
        self.config = {'account': self.account, 'region': self.region,
            'inventory': put('inventory', json.dumps({'hosts': hosts, 'vm_count': 11}).encode()),
            'kubectl': put('kubectl', b'fake executable', False), 'clusters': {
                c: {'kubeconfig': put(c, b'fake config'), 'kube_system_uid': c} for c in ('main', 'observ')}}
        source = KIT / 'scripts/operations/destroy_guard.py'
        self.bound.append({'path': str(source), 'sha256': digest(source.read_bytes()), 'private': False})
        plan = put('plan-json', b'{"resource_changes": []}')
        self.review = {'destroy_guard': self.config, 'bound_files': self.bound, 'disposal': True,
            'plan_path': '/fake/reviewed-plan', 'plan_json_path': plan['path'], 'plan_json_sha256': plan['sha256'],
            'allowed_addresses': [], 'retained_addresses': []}
        self.commands = Commands(self.root / 'commands',
            (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)).isoformat(), REFERENCE, run=self.fake_run)

    def fake_run(self, argv, **kwargs):
        self.calls.append(argv)
        result = {}
        if self.fail and self.fail in argv:
            return types.SimpleNamespace(returncode=1, stdout=b'', stderr=b'fake inspection failure')
        if 'head-object' in argv: result = {'ETag': 'fake-etag'}
        elif 'get-caller-identity' in argv: result = {'Account': self.account}
        elif 'describe-availability-zones' in argv: result = {'AvailabilityZones': [{'RegionName': self.region}]}
        elif 'describe-instances' in argv:
            selector = argv[-1].removeprefix('Name=tag:').split(',Values=')
            selected = [i for i in self.instances + [self.gateway]
                        if any(t['Key'] == selector[0] and t['Value'] == selector[1] for t in i['Tags'])]
            result = {'Reservations': [{'OwnerId': self.account, 'Instances': selected}]}
        elif 'namespace' in argv:
            cluster = Path(argv[argv.index('--kubeconfig') + 1]).name
            result = {'metadata': {'uid': cluster}}
        elif 'whoami' in argv: result = {'status': {'userInfo': {'username': 'fake-admin'}}}
        elif 'can-i' in argv: return types.SimpleNamespace(returncode=0, stdout=b'yes\n', stderr=b'')
        elif 'nodes' in argv:
            cluster = Path(argv[argv.index('--kubeconfig') + 1]).name
            result = {'items': [{'metadata': {'name': n, 'labels': {'created-by-sandbox-kit': 'true',
                'sandbox-kit-environment': NAMES['label']}}, 'status': {'addresses': [{'type': 'InternalIP', 'address': h['private_ip']}],
                'nodeInfo': {'kubeletVersion': 'v1.28.9+rke2r1'}, 'conditions': [{'type': 'Ready', 'status': 'True'}]}}
                for n,h in self.hosts.items() if n.startswith(REFERENCE + '-' + cluster + '-') and '-support-' not in n]}
        elif 'apply' in argv:
            layer = Path(argv[1].split('=',1)[1]).name
            self.deleted.append(layer)
            if layer == self.failure_layer: return types.SimpleNamespace(returncode=1, stdout=b'', stderr=b'fake apply failure')
        return types.SimpleNamespace(returncode=0, stdout=json.dumps(result).encode(), stderr=b'')

    def execute(self, stages=None):
        with patch('reference_capacity.CapacityPlan', FakePlan):
            return run_stages('destroy', stages if stages is not None else
                              {n: copy.deepcopy(self.review) for n in ('mosip','platform','capacity')},
                              self.commands, plan_factory=FakePlan)

    def blocked(self, pattern=None):
        with self.assertRaisesRegex((ValueError, RuntimeError), pattern or '.'):
            self.execute()
        self.assertEqual(self.deleted, [])

    def test_paused_shared_gateway_running_and_stale_running_metadata(self):
        self.review['recorded_status'] = 'running'
        for i in self.instances: i['State']['Name'] = 'stopped'
        # Shared gateway is outside both workload selectors, so its state cannot help.
        self.assertEqual(self.gateway['State']['Name'], 'running')
        self.blocked('Environment is paused. Run resume and verify before destroy.')

    def test_mixed_and_transitional_states(self):
        for state in ('stopped', 'pending', 'stopping', 'shutting-down', 'unknown'):
            with self.subTest(state=state):
                self.instances[0]['State']['Name'] = state
                self.blocked('partially running')

    def test_missing_extra_and_ambiguous_instances(self):
        original = copy.deepcopy(self.instances)
        self.instances.pop(); self.blocked('Missing or unexpected')
        self.instances = copy.deepcopy(original) + [dict(original[0], InstanceId='i-unexpected')]
        self.blocked('Missing or unexpected')
        self.instances = original; self.instances[0]['Tags'].pop()
        self.blocked('ownership')

    def test_inspection_failure_account_region_and_cluster_failure(self):
        for token in ('describe-instances','namespace','can-i','nodes'):
            with self.subTest(token=token):
                self.fail = token; self.blocked('inspection failed')
        self.fail = None; self.account = 'wrong'; self.blocked('account mismatch')
        self.account = '999900001111'; self.region = 'wrong'; self.blocked('region mismatch')

    def test_already_disposed_leading_layer_is_confirmed_in_order(self):
        stages = {n: copy.deepcopy(self.review) for n in ('mosip', 'platform', 'capacity')}
        # Terraform omits resource_changes entirely for an empty state. The refresh still sees helm_release.x.
        plan_raw = json.dumps({'format_version': '1.2', 'prior_state': {'values': {'root_module': {'child_modules': [
            {'resources': [{'address': 'helm_release.x', 'mode': 'managed'}]}]}}}}).encode()
        empty = self.root / 'empty-plan.json'; empty.write_bytes(plan_raw); empty.chmod(0o600)
        stages['mosip']['bound_files'] = self.bound + [{'path': str(empty), 'sha256': digest(plan_raw), 'private': True}]
        stages['mosip'].update(plan_json_path=str(empty), plan_json_sha256=digest(plan_raw))
        stages['mosip'].update(already_disposed=True, approved=True, authorization_id='user-2026-11-10-test',
                               plan_path=str(empty), plan_sha256=digest(plan_raw))
        original = self.fake_run
        state = {'listed': b''}
        def run(argv, **kwargs):
            if argv[:1] == ['terraform'] and 'show' in argv:
                return types.SimpleNamespace(returncode=0, stdout=plan_raw, stderr=b'')
            if argv[:1] == ['terraform'] and 'state' in argv:
                return types.SimpleNamespace(returncode=0, stdout=state['listed'], stderr=b'')
            return original(argv, **kwargs)
        self.commands.run = run
        result = self.execute(stages)
        self.assertEqual(self.deleted, ['platform', 'machines'])
        self.assertEqual(sum('get-caller-identity' in c for c in self.calls), 4)  # platform rechecks live state before releasing Rancher finalizers
        self.assertIn('survivors', result)
        # A layer that regained owners after review blocks everything after it.
        self.deleted, state['listed'] = [], b'helm_release.x\n'
        self.commands = type(self.commands)(self.root / 'commands-2', self.commands.expiry.isoformat(), REFERENCE, run=run)
        with self.assertRaisesRegex(DestroyBlocked, 'managed owners again'):
            self.execute(stages)
        self.assertEqual(self.deleted, [])
        # A stale entry the refresh already dropped is persisted away by applying the empty saved plan.
        listings = [b'helm_release.gone\ndata.terraform_remote_state.x\n', b'']
        def stale(argv, **kwargs):
            if argv[:1] == ['terraform'] and 'state' in argv:
                return types.SimpleNamespace(returncode=0, stdout=listings.pop(0) if listings else b'', stderr=b'')
            return run(argv, **kwargs)
        self.commands = type(self.commands)(self.root / 'commands-3', self.commands.expiry.isoformat(), REFERENCE, run=stale)
        self.execute(stages)
        self.assertEqual(self.deleted, ['mosip', 'platform', 'machines'])
        self.assertTrue(any(c[-1] == str(empty) for c in self.calls if 'apply' in c))

    def full_teardown(self, mosip=None, platform=None, spare=0):
        """Stages whose machines plan deletes every inventory VM (all but `spare` of them); each layer carries its own plan."""
        def deletes(kind, names):
            return [{'address': kind + '.' + n, 'mode': 'managed', 'type': kind, 'change': {'actions': ['delete'], 'before': {}}} for n in names]
        mosip = mosip if mosip is not None else deletes('helm_release', ['idrepo', 'ida']) + deletes('kubernetes_namespace_v1', ['ida'])
        platform = platform if platform is not None else deletes('helm_release', ['rancher']) + deletes('kubernetes_storage_class_v1', ['nfs'])
        machines = [{'address': 'aws_instance.host["%s"]' % n, 'mode': 'managed', 'type': 'aws_instance',
                     'change': {'actions': ['delete'], 'before': {'id': h['id']}}} for n, h in list(self.hosts.items())[spare:]]
        stages = {}
        for name, changes in (('mosip', mosip), ('platform', platform), ('capacity', machines)):
            raw = json.dumps({'resource_changes': changes}).encode()
            path = self.root / ('plan-' + name); path.write_bytes(raw); path.chmod(0o600)
            stages[name] = dict(copy.deepcopy(self.review), plan_json_path=str(path), plan_json_sha256=digest(raw),
                                allowed_addresses=[r['address'] for r in changes])
        self.state = {'mosip': {r['address'] for r in mosip}, 'platform': {r['address'] for r in platform}}
        self.removed = []
        original = self.fake_run
        def run(argv, **kwargs):
            if argv[:1] == ['terraform'] and 'state' in argv:
                layer = Path(argv[1].split('=', 1)[1]).name
                if 'rm' in argv:
                    self.removed.append(layer); self.state[layer] -= set(argv[argv.index('rm') + 2:])
                    return types.SimpleNamespace(returncode=0, stdout=b'', stderr=b'')
                listing = ''.join(a + '\n' for a in sorted(self.state.get(layer, ())))
                return types.SimpleNamespace(returncode=0, stdout=listing.encode(), stderr=b'')
            return original(argv, **kwargs)
        self.commands.run = run
        return stages

    def test_full_teardown_releases_in_cluster_owners_with_their_machines(self):
        result = self.execute(self.full_teardown())
        self.assertEqual(self.deleted, ['machines'])  # no Helm uninstall; only the VMs are destroyed
        self.assertEqual(self.removed, ['mosip', 'platform'])
        self.assertEqual(self.state, {'mosip': set(), 'platform': set()})
        self.assertEqual(result['in_cluster_disposal'], 'with-machines')
        self.assertEqual(result['released_with_machines'], {'mosip': 3, 'platform': 2})
        # The same live, identity and order guard ran before every layer; Rancher finalizers are never touched.
        self.assertEqual(sum('get-caller-identity' in c for c in self.calls), 3)
        self.assertEqual(sum('kube-system' in c for c in self.calls), 6)
        self.assertFalse(any('cattle-system' in c for c in self.calls))

    def test_with_machines_refuses_anything_but_reviewed_in_cluster_deletes(self):
        update = [{'address': 'helm_release.ida', 'mode': 'managed', 'type': 'helm_release', 'change': {'actions': ['update'], 'before': {}}}]
        bucket = [{'address': 'aws_s3_object.x', 'mode': 'managed', 'type': 'aws_s3_object', 'change': {'actions': ['delete'], 'before': {}}}]
        for case, kwargs in (('update', {'mosip': update}), ('aws owner', {'platform': bucket})):
            with self.subTest(case=case):
                stages = self.full_teardown(**kwargs)
                self.deleted = []
                with self.assertRaisesRegex(DestroyBlocked, 'Only in-cluster deletes'):
                    self.execute(stages)
                self.assertEqual((self.deleted, self.removed), ([], []))  # checked for every layer before any owner leaves
        stages = self.full_teardown()
        self.state['platform'].add('helm_release.unreviewed')
        self.deleted = []
        with self.assertRaisesRegex(DestroyBlocked, 'Live state differs'):
            self.execute(stages)
        self.assertEqual(self.deleted, [])
        self.assertNotIn('platform', self.removed)

    def test_entries_a_failed_uninstall_left_behind_leave_only_when_the_refresh_proved_them_gone(self):
        stages = self.full_teardown()
        reviewed = sorted(self.state['platform'])
        def with_prior(addresses):
            raw = json.loads(Path(stages['platform']['plan_json_path']).read_bytes())
            raw['prior_state'] = {'values': {'root_module': {'child_modules': [
                {'resources': [{'address': a, 'mode': 'managed'} for a in addresses]}]}}}
            data = json.dumps(raw).encode(); Path(stages['platform']['plan_json_path']).write_bytes(data)
            stages['platform']['plan_json_sha256'] = digest(data)
        stale = 'module.reference[0].module.observation.helm_release.ingress_nginx'
        # The refresh still sees it: not proven gone, so it blocks.
        with_prior(reviewed + [stale]); self.state['platform'].add(stale)
        with self.assertRaisesRegex(DestroyBlocked, 'Live state differs'):
            self.execute(stages)
        self.assertEqual(self.deleted, [])
        self.assertNotIn('platform', self.removed)
        # Purged by the earlier uninstall, so the refresh dropped it: it leaves with the reviewed owners.
        with_prior(reviewed); self.deleted, self.removed = [], []
        self.commands = type(self.commands)(self.root / 'commands-2', self.commands.expiry.isoformat(), REFERENCE, run=self.commands.run)
        self.state['mosip'] = {r['address'] for r in json.loads(Path(stages['mosip']['plan_json_path']).read_bytes())['resource_changes']}
        result = self.execute(stages)
        self.assertEqual(self.deleted, ['machines'])
        self.assertEqual(result['released_with_machines'], {'mosip': 3, 'platform': 3})
        self.assertEqual(self.state['platform'], set())
        from destroy_guard import resource_type
        self.assertEqual(resource_type('module.a[0].kubernetes_storage_class_v1.nfs["nfs.csi"]'), 'kubernetes_storage_class_v1')

    def test_a_machines_plan_that_keeps_any_vm_keeps_the_uninstall_path(self):
        result = self.execute(self.full_teardown(spare=1))
        self.assertEqual(result['in_cluster_disposal'], 'uninstall')
        self.assertEqual(self.deleted, ['mosip', 'platform', 'machines'])
        self.assertEqual(self.removed, [])

    def test_already_disposed_layer_cannot_follow_a_remaining_layer(self):
        stages = {n: copy.deepcopy(self.review) for n in ('mosip', 'platform', 'capacity')}
        stages['platform']['already_disposed'] = True
        with self.assertRaisesRegex(ValueError, 'leading layers'):
            self.execute(stages)
        self.assertEqual(self.deleted, [])

    def test_live_ready_overrides_stale_paused_metadata_and_orders_teardown(self):
        self.review['recorded_status'] = 'paused'
        self.execute()
        self.assertEqual(self.deleted, ['mosip','platform','machines'])
        self.assertEqual(sum('get-caller-identity' in c for c in self.calls), 4)
        self.assertFalse(any('start-instances' in c for c in self.calls))
        self.assertTrue(all(c[-1] == '/fake/reviewed-plan' for c in self.calls if 'apply' in c))

    def test_application_and_platform_failure_stop_dependents(self):
        for layer, expected in [('mosip',['mosip']), ('platform',['mosip','platform'])]:
            with self.subTest(layer=layer):
                self.commands.used.clear()
                for p in self.commands.work.iterdir(): p.unlink()
                self.commands._destroy_completed = []
                self.deleted.clear(); self.failure_layer = layer
                with self.assertRaises(RuntimeError): self.execute()
                self.assertEqual(self.deleted, expected)

    def test_lock_required_and_state_rechecked_after_acquisition(self):
        os.environ['KIT_OPERATION_GUARD'] = 'environment/other'
        self.blocked('lifecycle lock')
        self.assertFalse(self.calls)
        os.environ['KIT_OPERATION_GUARD'] = 'environment/' + REFERENCE
        for i in self.instances: i['State']['Name'] = 'stopped'
        self.blocked('Environment is paused')

    def test_machine_and_platform_cleanup_cannot_skip_application_cleanup(self):
        for layer in ('platform','machines'):
            with self.assertRaisesRegex(DestroyBlocked, 'one locked ordered execution'):
                FakePlan(self.commands, KIT / 'terraform/layers' / layer, self.review).apply(layer)
        self.assertEqual(self.deleted, [])

    def test_recheck_detects_vm_stop_between_layers(self):
        original = self.fake_run
        def run(argv, **kwargs):
            result = original(argv, **kwargs)
            if 'apply' in argv:
                self.instances[0]['State']['Name'] = 'stopped'
            return result
        self.commands.run = run
        with self.assertRaisesRegex(DestroyBlocked, 'partially running'): self.execute()
        self.assertEqual(self.deleted, ['mosip'])

    def test_retained_policy_blocks_before_first_delete(self):
        self.review['retained_addresses'] = ['retained.disk']
        self.review['allowed_addresses'] = ['retained.disk']
        self.blocked('retained resources')

    def later_policy_conflict(self, stage, shared=False):
        stages = {n: copy.deepcopy(self.review) for n in ('mosip','platform','capacity')}
        review = stages[stage]
        if shared:
            raw = {'resource_changes': [{'change': {'before': {'tags': {'KitRole': 'wireguard'}}}}]}
            path = self.root / (stage + '-shared-plan.json')
            path.write_text(json.dumps(raw)); path.chmod(0o600)
            review['plan_json_path'] = str(path)
            review['plan_json_sha256'] = digest(path.read_bytes())
            reason = 'shared foundations'
        else:
            review['retained_addresses'] = ['retained.' + stage]
            review['allowed_addresses'] = ['retained.' + stage]
            reason = 'retained resources'
        with self.assertRaisesRegex(DestroyBlocked, reason):
            self.execute(stages)
        self.assertEqual(self.deleted, [])
        self.assertFalse(any('apply' in c for c in self.calls))

    def test_platform_retention_conflict_preflights_before_any_deletion(self):
        self.later_policy_conflict('platform')

    def test_capacity_retention_conflict_preflights_before_any_deletion(self):
        self.later_policy_conflict('capacity')

    def test_platform_shared_resource_conflict_preflights_before_any_deletion(self):
        self.later_policy_conflict('platform', shared=True)

    def test_capacity_shared_resource_conflict_preflights_before_any_deletion(self):
        self.later_policy_conflict('capacity', shared=True)

    def test_cluster_identity_anonymous_and_denied_authorization(self):
        original = self.fake_run
        for token, replacement, reason in [
            ('namespace', {'metadata': {'uid': 'wrong'}}, 'cluster identity mismatch'),
            ('whoami', {'status': {'userInfo': {'username': 'system:anonymous'}}}, 'not authenticated'),
            ('can-i', b'no', 'authorization failed')]:
            with self.subTest(token=token):
                def run(argv, **kwargs):
                    if token in argv:
                        raw = replacement if isinstance(replacement, bytes) else json.dumps(replacement).encode()
                        return types.SimpleNamespace(returncode=0, stdout=raw, stderr=b'')
                    return original(argv, **kwargs)
                self.commands.run = run
                self.blocked(reason)

    def test_shared_foundation_and_retained_scope_are_never_passed_to_executor(self):
        raw = {'resource_changes': [{'change': {'before': {'tags': {'KitSharedBase': SHARED}}}}]}
        path = Path(self.review['plan_json_path']); path.write_text(json.dumps(raw))
        self.review['plan_json_sha256'] = digest(path.read_bytes())
        self.blocked('shared foundations')

    def test_missing_or_replaced_lifecycle_lock_receipt_blocks(self):
        os.environ['KIT_OPERATION_LOCK'] = '{}'
        self.blocked('lock receipt')

    def test_real_saved_plan_decoding_cannot_bypass_live_guard(self):
        plan = {'resource_changes': [{'mode': 'managed', 'address': 'module.app.release',
            'type': 'helm_release', 'change': {'actions': ['delete'], 'before': {'name': 'fake-app'}}}]}
        raw = json.dumps(plan).encode()
        Path(self.review['plan_json_path']).write_bytes(raw)
        self.review['plan_json_sha256'] = digest(raw)
        for label, data in [('tfvars', b'{}'), ('plan', b'fake-binary')]:
            path = self.root / label; path.write_bytes(data); path.chmod(0o600)
            self.review[label + '_path'] = str(path)
            self.review[label + '_sha256'] = digest(data)
        self.review.update(approved=True, authorization_id='mock-only', capacity_apply_allowed=False,
                           allowed_addresses=['module.app.release'])
        # The plan-json fixture is also in bound_files; refresh that binding.
        for row in self.bound:
            if row['path'] == self.review['plan_json_path']: row['sha256'] = digest(raw)
        original = self.fake_run
        def run(argv, **kwargs):
            if 'show' in argv:
                self.calls.append(argv)
                return types.SimpleNamespace(returncode=0, stdout=raw, stderr=b'')
            return original(argv, **kwargs)
        self.commands.run = run
        for i in self.instances: i['State']['Name'] = 'stopped'
        with self.assertRaisesRegex(DestroyBlocked, 'Environment is paused'):
            SavedPlan(self.commands, KIT / 'terraform/layers/mosip', self.review).apply('real-plan')
        self.assertTrue(any('show' in c for c in self.calls))
        self.assertEqual(self.deleted, [])

    def test_environment_resource_shared_base_link_is_not_shared_ownership(self):
        raw = {'resource_changes': [{'change': {'before': {'tags': {
            'KitSharedBase': SHARED, 'KitEnvironment': REFERENCE,
            'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': NAMES['label']}}}}]}
        path = Path(self.review['plan_json_path']); path.write_text(json.dumps(raw))
        self.review['plan_json_sha256'] = digest(path.read_bytes())
        self.commands._destroy_completed = ['mosip','platform']
        plan = FakePlan(self.commands, KIT / 'terraform/layers/machines', self.review)
        self.assertEqual(before_disposal(plan), 'machines')
        self.assertEqual(self.deleted, [])

    def test_old_disposal_review_fails_closed(self):
        del self.review['destroy_guard']; self.blocked('inspection contract')

    def test_actions_and_local_cli_share_dispatcher_and_non_cancelling_group(self):
        workflow = (KIT / '.github/workflows/sandbox-kit-reference-stages.yml').read_text()
        self.assertIn('scripts/operations/with_guard.py', workflow)
        self.assertIn('scripts/operations/reference_stages.py --action "$ACTION"', workflow)
        self.assertIn('cancel-in-progress: false', workflow)
        self.assertIn('mosip platform machines', workflow)

    def test_reference_lifecycle_cannot_select_an_alternate_lock_bucket(self):
        args = ['with_guard.py','--profile','fixture-profile','--account','999900001111','--region','ap-south-1',
            '--bucket','different-bucket','--scope','environment','--identity','sandboxkit','--','fake-pause']
        with patch.object(sys,'argv',args), patch.object(with_guard,'session') as session:
            with self.assertRaises(SystemExit): with_guard.main()
            session.assert_not_called()
        self.assertEqual(self.deleted, [])

    def test_concurrent_s3_lock_rejected_without_starting_child(self):
        args = ['with_guard.py','--profile','fixture-profile','--account','999900001111','--region','ap-south-1',
            '--bucket','mosip-sandbox-kit-tfstate-999900001111-ap-south-1','--scope','environment','--identity','sandboxkit','--','fake-destroy']
        conflict = types.SimpleNamespace(returncode=1, stdout='', stderr='PreconditionFailed')
        with patch.object(sys,'argv',args), patch.object(with_guard,'session',return_value=(dict(os.environ), ['aws'])), \
             patch.object(with_guard.subprocess,'run',return_value=conflict), patch.object(with_guard.subprocess,'Popen') as child:
            self.assertEqual(with_guard.main(),75)
            child.assert_not_called()


if __name__ == '__main__': unittest.main()
