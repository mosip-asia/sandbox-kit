import copy
import datetime
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT/'scripts/operations'))
import review_preparation as rp
from run_summary import summarize

sha = lambda data: hashlib.sha256(data).hexdigest()
NOW = datetime.datetime(2026, 11, 9, tzinfo=datetime.timezone.utc)


class PublicEntryDnsCollision(unittest.TestCase):
    def test_exact_and_wildcard_names_fail_closed(self):
        domain = 'sandboxkit.sandbox.example.org'
        self.assertFalse(rp._public_entry_dns_conflicts({'ResourceRecordSets': []}, domain))
        for name in (f'register.{domain}.', f'iam.{domain}.', f'*.{domain}.', f'\\052.{domain}.'):
            with self.subTest(name=name):
                self.assertTrue(rp._public_entry_dns_conflicts({'ResourceRecordSets': [{'Name': name}]}, domain))

    def test_incomplete_inventory_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'inventory is incomplete'):
            rp._public_entry_dns_conflicts({'IsTruncated': True, 'ResourceRecordSets': []}, 'example.invalid')
        with self.assertRaisesRegex(ValueError, 'inventory is incomplete'):
            rp._public_entry_dns_conflicts({}, 'example.invalid')


class Fixture(unittest.TestCase):
    def test_selection_review_binds_host_shape_sources_without_reference_profile_churn(self):
        selection = {row['path'] for row in rp.destroy_sources(KIT, 'hackathon-small')}
        reference = {row['path'] for row in rp.destroy_sources(KIT, 'sandboxkit')}
        for name in ('scripts/implementation/kit_machines.py',
                     'scripts/implementation/profile_sizes.py',
                     'scripts/implementation/profile_selection.py',
                     'terraform/profiles/instance-types.json',
                     'terraform/profiles/profiles.json'):
            self.assertIn(rp.SOURCE + name, selection)
            self.assertNotIn(rp.SOURCE + name, reference)

    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.kit, self.bundle, self.candidate = root/'kit', root/'bundle', root/'candidate'
        self.kit.mkdir(); self.bundle.mkdir()
        (self.kit/'a.py').write_bytes(b'new'); (self.bundle/'in.json').write_bytes(b'input')
        (self.bundle/'prepared.tfplan').write_bytes(b'plan'); (self.bundle/'prepared-plan.json').write_bytes(b'{}')
        (self.bundle/'stray').write_bytes(b'not bound')
        rows = [{'path': rp.SOURCE+'a.py', 'sha256': sha(b'old'), 'private': False},
                {'path': rp.BUNDLE+'in.json', 'sha256': sha(b'input'), 'private': True},
                {'path': rp.BUNDLE+'prepared.tfplan', 'sha256': sha(b'plan'), 'private': True},
                {'path': rp.BUNDLE+'prepared-plan.json', 'sha256': sha(b'{}'), 'private': True}]
        self.review = {'environment': 'sandboxkit', 'kit_revision': 'old', 'expires_at': '2026-01-01T00:00:00+00:00', 'stages': {'mosip': {
            'approved': True, 'authorization_id': 'user-old', 'capacity_apply_allowed': False, 'bound_files': rows,
            'plan_path': rp.BUNDLE+'prepared.tfplan', 'plan_json_path': rp.BUNDLE+'prepared-plan.json', 'plan_sha256': sha(b'plan'),
            'allowed_addresses': ['x'], 'plan_json_sha256': sha(b'{}'),
            'capability': {'phase': 'partner', 'iam_recovery_allowed': True,
                           'nested': {'path': rp.SOURCE+'a.py', 'sha256': sha(b'old')}}}}}

    def rebound(self, records=()):
        return rp.rebind(copy.deepcopy(self.review), self.kit, self.bundle, 'new', list(records))

    def test_selection_reviews_allow_only_the_internal_r0_stages(self):
        for name in ('capacity', 'hosts', 'platform', 'mosip'):
            review = {'environment': 'hackathon-small', 'stages': {name: {'approved': False}}}
            self.assertIsNotNone(rp.plain_stage(review))
        for name in ('observation', 'rancher'):
            with self.subTest(name=name):
                self.assertIsNone(rp.plain_stage({'environment': 'hackathon-small', 'stages': {name: {}}}))
        stages = {name: {'disposal': True} for name in ('mosip', 'platform', 'capacity')}
        self.assertEqual(len(rp.destroy_stages({'environment': 'hackathon-small', 'stages': stages})), 3)
        with self.assertRaisesRegex(ValueError, 'not declared'):
            rp.plain_stage({'environment': 'unregistered', 'stages': {'capacity': {}}})

    def test_selection_lifecycle_rebind_checks_live_two_host_inventory(self):
        from tests.test_profile_cluster import inventory
        env = 'hackathon-small'
        selected = inventory()
        instances = []
        for host in selected['hosts'].values():
            instances.append({'InstanceId': host['id'], 'PrivateIpAddress': host['private_ip'],
                'Tags': [{'Key': key, 'Value': value} for key, value in {
                    'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': env + '-sandbox-kit',
                    'KitEnvironment': env}.items()],
                'BlockDeviceMappings': [{'Ebs': {'VolumeId': disk['volume_id']}}
                                        for disk in host['data_disks'].values()]})
        stage = {'inventory': {'path': rp.BUNDLE + rp.HOST_INVENTORY, 'sha256': 'old'},
                 'bound_files': []}
        fetch = lambda name, target: Path(target).write_text(json.dumps(selected))
        describe = lambda ids: {'Reservations': [{'Instances': instances}]}
        rp.rebuilt_capacity(stage, self.bundle, fetch, describe, env)
        self.assertEqual(len(stage['retained_volumes']), 2)
        self.assertEqual(stage['inventory']['sha256'], sha((self.bundle/rp.HOST_INVENTORY).read_bytes()))
        instances[0]['Tags'] = []
        with self.assertRaisesRegex(ValueError, 'not Kit-owned'):
            rp.rebuilt_capacity(stage, self.bundle, fetch, describe, env)

    def test_rebind_moves_only_source_hashes(self):
        stage = self.rebound()['stages']['mosip']
        self.assertEqual(stage['bound_files'][0]['sha256'], sha(b'new'))
        self.assertEqual(stage['capability']['nested']['sha256'], sha(b'new'))
        self.assertEqual(stage['bound_files'][1]['sha256'], sha(b'input'))

    def test_rebind_adds_new_capability_sources(self):
        (self.kit/'added.py').write_bytes(b'added')
        record = {'path': rp.SOURCE+'added.py', 'sha256': sha(b'added'), 'private': False}
        self.assertIn(record, self.rebound([record])['stages']['mosip']['bound_files'])

    def test_rebind_rejects_changed_protected_input(self):
        (self.bundle/'in.json').write_bytes(b'tampered')
        with self.assertRaises(ValueError):
            self.rebound()

    def test_rebind_rejects_unknown_location(self):
        self.review['stages']['mosip']['bound_files'][0]['path'] = '/tmp/elsewhere'
        with self.assertRaises(ValueError):
            self.rebound()

    def test_partner_recover_is_always_unapproved(self):
        stage = rp.partner_recover(self.rebound())['stages']['mosip']
        self.assertIs(stage['approved'], False)
        self.assertNotIn('authorization_id', stage)
        self.assertIs(stage['capability']['partner_resume_allowed'], True)
        self.assertIs(stage['capability']['iam_recovery_allowed'], False)

    def test_partner_recover_requires_saved_partner_review(self):
        review = self.rebound(); review['stages']['mosip']['capability']['phase'] = 'bootstrap'
        with self.assertRaises(ValueError):
            rp.partner_recover(review)
        review = self.rebound(); del review['stages']['mosip']['plan_path']
        with self.assertRaises(ValueError):
            rp.partner_recover(review)

    def test_diagnose_and_reconcile_can_never_run_the_continuation(self):
        for recipe in (rp.partner_diagnose, rp.partner_reconcile):
            stage = recipe(rp.partner_recover(self.rebound()))['stages']['mosip']
            self.assertNotIn('partner_resume_allowed', stage['capability'])
            self.assertIs(stage['approved'], False)
        self.assertIs(rp.partner_diagnose(self.rebound())['stages']['mosip']['capability']['partner_diagnosis'], True)
        self.assertNotIn('partner_diagnosis', rp.partner_reconcile(rp.partner_diagnose(self.rebound()))['stages']['mosip']['capability'])

    def test_phase_plan_drops_saved_plan_and_resume(self):
        review = rp.partner_recover(self.rebound())
        stage = rp.phase_plan(review, 'licensing')['stages']['mosip']
        self.assertEqual(stage['capability']['phase'], 'licensing')
        self.assertNotIn('partner_resume_allowed', stage['capability'])
        self.assertFalse(any(k in stage for k in rp.PLAN_FIELDS))
        self.assertFalse(any(r['path'].endswith(('prepared.tfplan', 'prepared-plan.json')) for r in stage['bound_files']))
        with self.assertRaises(ValueError):
            rp.phase_plan(self.rebound(), 'services')

    def services_fixture(self):
        (self.bundle/'esignet').mkdir(exist_ok=True)
        previous = {'configuration': {'a': 1}, 'applications': {'b': 2}, 'esignet_initializers': {'partner': {'c': 3}}}
        (self.bundle/'mosip.tfvars.json').write_text(json.dumps(previous))
        lock = b'lock'
        (self.bundle/'esignet/extended-lock.json').write_bytes(lock)
        input_row = {'path': rp.GENERATED+'esignet.json', 'sha256': sha(b'compiled')}
        compiled = dict(previous, esignet={'stage': 'services', 'inputs': {'esignet': input_row}})
        files = {'services.candidate.tfvars.json': json.dumps(compiled).encode(), 'esignet.json': b'compiled', 'extended-lock.json': lock,
                 'retained.json': b'r', 'initialization-handoff.json': b'h', 'credentials.json': b'c'}
        def fetch(name, target):
            target.write_bytes(files[name])
        review = self.rebound()
        review['stages']['mosip']['capability']['lock'] = {'path': rp.BUNDLE+'esignet/extended-lock.json', 'sha256': sha(lock)}
        return review, fetch, files, compiled

    def test_services_plan_binds_compiled_inputs_and_drops_saved_plan(self):
        review, fetch, _, _ = self.services_fixture()
        stage = rp.services_plan(review, self.bundle, fetch)['stages']['mosip']
        self.assertEqual(stage['capability']['phase'], 'services')
        self.assertEqual(stage['capability']['initialization_handoff']['sha256'], sha(b'h'))
        tfvars = json.loads((self.bundle/'mosip.tfvars.json').read_bytes())
        self.assertEqual(tfvars['esignet']['inputs']['esignet']['path'], rp.BUNDLE+'esignet/esignet.json')
        self.assertEqual(stage['tfvars_sha256'], sha((self.bundle/'mosip.tfvars.json').read_bytes()))
        self.assertIn(rp.BUNDLE+'esignet/esignet.json', {r['path'] for r in stage['bound_files']})
        self.assertFalse(any(k in stage for k in rp.PLAN_FIELDS))

    def test_services_plan_refuses_to_change_completed_owners(self):
        review, fetch, files, compiled = self.services_fixture()
        files['services.candidate.tfvars.json'] = json.dumps(dict(compiled, applications={'b': 9})).encode()
        with self.assertRaises(ValueError):
            rp.services_plan(review, self.bundle, fetch)

    def test_services_plan_refuses_changed_lock(self):
        review, fetch, files, _ = self.services_fixture()
        files['extended-lock.json'] = b'other'
        with self.assertRaises(ValueError):
            rp.services_plan(review, self.bundle, fetch)

    def test_services_prepare_binds_the_licensing_handoff(self):
        (self.bundle/'bootstrap-inputs').mkdir()
        (self.bundle/rp.HANDOFF).write_bytes(b'old')
        review = {'environment': 'sandboxkit', 'stages': {'mosip': {'approved': False, 'capacity_apply_allowed': False,
            'esignet_preparation': {'initialization_handoff': rp.BUNDLE+rp.HANDOFF},
            'bound_files': [{'path': rp.BUNDLE+rp.HANDOFF, 'sha256': sha(b'old'), 'private': True}]}}}
        def fetch(name, target):
            self.assertEqual(name, 'esignet-initialization-handoff.json')
            target.write_bytes(b'sealed')
        def deployed(target):
            target.write_bytes(b'deployed-lock')
        stage = rp.services_prepare(review, self.bundle, fetch, deployed)['stages']['mosip']
        self.assertEqual(stage['bound_files'][0]['sha256'], sha(b'sealed'))
        self.assertEqual(stage['esignet_preparation']['retained_lock'], rp.BUNDLE+rp.RETAINED_LOCK)
        self.assertIn({'path': rp.BUNDLE+rp.RETAINED_LOCK, 'sha256': sha(b'deployed-lock'), 'private': True}, stage['bound_files'])

    def test_same_release_allows_only_the_unrelated_source_hash(self):
        sys.path.insert(0, str(KIT/'scripts/implementation'))
        from prepare_esignet_environment import same_release
        source = 'scripts/operations/foundation_support.py'
        base = {'files': {source: 'a'*64, 'other.py': 'b'*64}, 'foundation': {'n': {'kit_path': source, 'sha256': 'a'*64}}, 'charts': [{'sha256': 'c'*64}]}
        changed = copy.deepcopy(base); changed['files'][source] = 'd'*64; changed['foundation']['n']['sha256'] = 'd'*64
        self.assertTrue(same_release(base, changed))
        for mutate in (lambda v: v['files'].__setitem__('other.py', 'e'*64),
                       lambda v: v['charts'][0].__setitem__('sha256', 'e'*64),
                       lambda v: v.__setitem__('extra', 1)):
            other = copy.deepcopy(base); mutate(other)
            with self.subTest(other=other):
                self.assertFalse(same_release(base, other))

    def test_candidate_holds_only_bound_files(self):
        review = rp.partner_recover(self.rebound())
        digest, names = rp.write_candidate(review, self.bundle, self.candidate)
        self.assertEqual(digest, sha((self.candidate/'stage.json').read_bytes()))
        self.assertNotIn('stray', names)
        self.assertFalse((self.candidate/'stray').exists())
        self.assertEqual((self.candidate/'in.json').stat().st_mode & 0o077, 0)

    def test_publish_refuses_existing_prefix(self):
        self.candidate.mkdir(); (self.candidate/'stage.json').write_bytes(b'x')
        run = mock.Mock(return_value=mock.Mock(returncode=0, stdout=json.dumps({'Contents': [{'Key': 'k', 'Size': 1}]}).encode()))
        with self.assertRaises(ValueError):
            rp.publish('a'*64, self.candidate, run)
        self.assertEqual(run.call_count, 1)

    def test_publish_verifies_inventory(self):
        self.candidate.mkdir(); (self.candidate/'stage.json').write_bytes(b'x')
        key = rp.PREFIX+'a'*64+'/stage.json'
        answers = [b'{}', b'', json.dumps({'Contents': [{'Key': key, 'Size': 1}]}).encode()]
        run = mock.Mock(side_effect=[mock.Mock(returncode=0, stdout=a) for a in answers])
        self.assertEqual(rp.publish('a'*64, self.candidate, run), (1, 1))
        answers[2] = json.dumps({'Contents': [{'Key': key, 'Size': 9}]}).encode()
        run = mock.Mock(side_effect=[mock.Mock(returncode=0, stdout=a) for a in answers])
        with self.assertRaises(RuntimeError):
            rp.publish('a'*64, self.candidate, run)

    def candidate_review(self):
        review = rp.partner_recover(self.rebound())
        review['expires_at'] = (NOW+datetime.timedelta(hours=1)).isoformat()
        return review

    def test_approve_requires_exact_commit_and_authorization(self):
        run = mock.Mock(side_effect=[mock.Mock(returncode=0, stdout=x) for x in [b'{}', b'', b'{}']])
        with mock.patch.object(rp, 'publish', return_value=(1, 1)):
            review, _, _ = rp.approve(self.candidate_review(), 'user-2026-11-09-esignet-recovery', self.bundle, self.candidate, 'new', NOW, run)
        self.assertIs(review['stages']['mosip']['approved'], True)
        for args in (('user-2026-11-09-esignet-recovery', 'other', NOW), ('not-a-user-id', 'new', NOW),
                     ('user-2026-11-09-esignet-recovery', 'new', NOW+datetime.timedelta(hours=2))):
            with self.subTest(args=args), self.assertRaises(ValueError):
                rp.approve(self.candidate_review(), args[0], self.bundle, self.candidate, args[1], args[2], run)

    def test_approve_refuses_already_approved_or_planless(self):
        review = self.candidate_review(); review['stages']['mosip']['approved'] = True
        with self.assertRaises(ValueError):
            rp.approve(review, 'user-2026-11-09-esignet-recovery', self.bundle, self.candidate, 'new', NOW)
        review = self.candidate_review(); del review['stages']['mosip']['plan_path']
        with self.assertRaises(ValueError):
            rp.approve(review, 'user-2026-11-09-esignet-recovery', self.bundle, self.candidate, 'new', NOW)

    def test_journey_review_is_planless_and_only_then_approvable_without_a_plan(self):
        review = self.rebound(); review['stages']['mosip']['capability']['phase'] = 'verify'
        stage = rp.journey_review(review)['stages']['mosip']
        self.assertIs(stage['journey_only'], True)
        self.assertIs(stage['approved'], False)
        self.assertFalse(any(k in stage for k in rp.PLAN_FIELDS))
        review['expires_at'] = (NOW+datetime.timedelta(hours=1)).isoformat()
        with mock.patch.object(rp, 'publish', return_value=(1, 1)):
            approved, _, _ = rp.approve(review, 'user-2026-11-10-esignet-journey', self.bundle, self.candidate, 'new', NOW)
        self.assertIs(approved['stages']['mosip']['approved'], True)
        with self.assertRaises(ValueError):
            rp.journey_review(self.rebound())

    def test_lifecycle_review_rebinds_source_and_keeps_inventory(self):
        (self.bundle/'inventory.json').write_bytes(b'inventory')
        rows = [{'path': rp.SOURCE+'a.py', 'sha256': sha(b'old'), 'private': False},
                {'path': rp.BUNDLE+'inventory.json', 'sha256': sha(b'inventory'), 'private': True}]
        review = {'environment': 'sandboxkit', 'kit_revision': 'old', 'expires_at': (NOW+datetime.timedelta(hours=1)).isoformat(),
                  'stages': {'capacity': {'approved': True, 'authorization_id': 'old', 'action': 'pause', 'capacity_apply_allowed': False,
                             'inventory': {'path': rp.BUNDLE+'inventory.json', 'sha256': sha(b'inventory')},
                             'retained_volumes': {'i-1': ['vol-1']}, 'bound_files': rows}}}
        stage = rp.lifecycle_review(copy.deepcopy(review), self.kit, self.bundle, 'new', 'pause')['stages']['capacity']
        self.assertEqual(stage['bound_files'][0]['sha256'], sha(b'new'))
        self.assertIs(stage['approved'], False)
        with self.assertRaises(ValueError):
            rp.lifecycle_review(copy.deepcopy(review), self.kit, self.bundle, 'new', 'resume')
        (self.bundle/'inventory.json').write_bytes(b'changed')
        with self.assertRaises(ValueError):
            rp.lifecycle_review(copy.deepcopy(review), self.kit, self.bundle, 'new', 'pause')
        (self.bundle/'inventory.json').write_bytes(b'inventory')
        unapproved = rp.lifecycle_review(copy.deepcopy(review), self.kit, self.bundle, 'new', 'pause')
        unapproved['expires_at'] = (NOW+datetime.timedelta(hours=1)).isoformat()
        with mock.patch.object(rp, 'publish', return_value=(1, 1)):
            approved, _, _ = rp.approve(unapproved, 'user-2026-11-10-esignet-pause', self.bundle, self.candidate, 'new', NOW)
        self.assertIs(approved['stages']['capacity']['approved'], True)

    def test_lifecycle_review_rebinds_to_a_rebuilt_capacity_run(self):
        names = [('main-control', 3), ('main-etcd', 3), ('main-worker', 2), ('main-support', 1), ('observ-control', 1), ('observ-support', 1)]
        from reference_cluster import GROUPS
        hosts, index = {}, 0
        for group, count in names:
            for n in range(1, count+1):
                index += 1
                hosts['sandboxkit-%s-%d' % (group, n)] = {'id': 'i-%017x' % index, 'private_ip': '10.0.3.%d' % index, 'public_ipv4': False,
                                                          'roles': sorted(GROUPS[group][1]), 'instance_type': 't3a.large', 'root_disk_gib': 64,
                                                          'data_disks': {'nfs': {'volume_id': 'vol-data%d' % index}} if 'support' in group else {}}
        inventory = json.dumps({'hosts': hosts, 'status': 'ready', 'vm_count': 11}).encode()
        (self.bundle/'inventory.json').write_bytes(b'old inventory')
        rows = [{'path': rp.SOURCE+'a.py', 'sha256': sha(b'old'), 'private': False},
                {'path': rp.BUNDLE+'inventory.json', 'sha256': sha(b'old inventory'), 'private': True}]
        review = {'environment': 'sandboxkit', 'kit_revision': 'old', 'expires_at': (NOW+datetime.timedelta(hours=1)).isoformat(),
                  'stages': {'capacity': {'approved': True, 'authorization_id': 'old', 'action': 'resume', 'capacity_apply_allowed': False,
                             'inventory': {'path': rp.BUNDLE+'inventory.json', 'sha256': sha(b'old inventory')},
                             'retained_volumes': {'i-old': ['vol-old']}, 'bound_files': rows}}}
        fetched = []
        def fetch(name, target):
            fetched.append(name); Path(target).write_bytes(inventory)
        def live(tags=None, missing=None, address=None):
            instances = []
            for h in hosts.values():
                volumes = ['vol-root-' + h['id']] + [d['volume_id'] for d in h['data_disks'].values() if d['volume_id'] != missing]
                instances.append({'InstanceId': h['id'], 'PrivateIpAddress': address or h['private_ip'],
                                  'Tags': tags or [{'Key': 'created-by-sandbox-kit', 'Value': 'true'},
                                                   {'Key': 'sandbox-kit-environment', 'Value': 'sandboxkit-sandbox-kit'}],
                                  'BlockDeviceMappings': [{'Ebs': {'VolumeId': v}} for v in volumes]})
            return lambda ids: {'Reservations': [{'Instances': instances}]}
        stage = rp.lifecycle_review(copy.deepcopy(review), self.kit, self.bundle, 'new', 'resume', fetch=fetch, describe=live())['stages']['capacity']
        self.assertEqual(fetched, ['foundation-inventory.json'])
        self.assertEqual(stage['inventory']['sha256'], sha(inventory))
        self.assertIn({'path': rp.BUNDLE+'inventory.json', 'sha256': sha(inventory), 'private': True}, stage['bound_files'])
        self.assertEqual(stage['retained_volumes']['i-%017x' % 9], ['vol-data9', 'vol-root-i-%017x' % 9])
        self.assertEqual(len(stage['retained_volumes']), 11)
        self.assertIs(stage['approved'], False)
        for bad in (live(tags=[{'Key': 'created-by-sandbox-kit', 'Value': 'true'}]), live(missing='vol-data9'), live(address='10.9.9.9')):
            with self.assertRaises(ValueError):
                rp.lifecycle_review(copy.deepcopy(review), self.kit, self.bundle, 'new', 'resume', fetch=fetch, describe=bad)

    def test_capacity_reviews_other_than_lifecycle_are_refused(self):
        review = {'environment': 'sandboxkit', 'stages': {'capacity': {'action': 'deploy', 'capacity_apply_allowed': True}}}
        with self.assertRaises(ValueError):
            rp.single_stage(review)

    def test_prepare_rejects_unknown_recipe(self):
        with self.assertRaises(ValueError):
            rp.prepare(self.review, 'anything-else', self.bundle, self.candidate, 'new', NOW, [])

    def test_wrong_environment_or_stage_set_is_rejected(self):
        for change in ({'environment': 'other'}, {'stages': {'mosip': {}, 'platform': {}}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                rp.stage_of(dict(self.review, **change))


class Summary(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.logs = Path(temp.name); (self.logs/'commands').mkdir()

    def test_only_named_fields_are_printed(self):
        value = {'presence': 'owned', 'secret_value': 'SHOULD-NOT-APPEAR', 'initialization': {'recovered': True, 'token': 'SHOULD-NOT-APPEAR'},
                 'initialization_handoff': {'misp': {'status': 'verified', 'key_sha256': 'SHOULD-NOT-APPEAR', 'temporary_iam_user_absent': True}}}
        (self.logs/'stage.log').write_text(json.dumps(value)+'\n')
        text = json.dumps(summarize(self.logs))
        self.assertNotIn('SHOULD-NOT-APPEAR', text)
        self.assertIn('"recovered": true', text)
        self.assertIn('"licence_hash_present": true', text)

    def test_diagnosis_prints_only_counts_booleans_and_status(self):
        value = {'partner_diagnosis': {'misp_active': 1, 'hash': 'SHOULD-NOT-APPEAR', 'receipt_status': 'started',
                                       'licences': [{'active': True, 'key_sha256': 'SHOULD-NOT-APPEAR'}]}}
        (self.logs/'stage.log').write_text(json.dumps(value)+'\n')
        result = summarize(self.logs)['outcome']['partner_diagnosis']
        self.assertEqual(result, {'misp_active': 1, 'receipt_status': 'started', 'licences': [{'active': True}]})

    def test_failure_line_keeps_detail_but_hides_bearer_tokens(self):
        jwt = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.signature'
        (self.logs/'stage.log').write_text('Traceback\nValueError: bad UIN 2363123456 with ' + jwt + '\n')
        result = summarize(self.logs)
        self.assertIn('2363123456', result['failure'])
        self.assertIn('<token>', result['failure'])
        self.assertNotIn(jwt, result['failure'])

    def test_plan_counts(self):
        (self.logs/'stage.log').write_text('')
        (self.logs/'commands/prepared-plan.json').write_text(json.dumps({'resource_changes': [
            {'mode': 'managed', 'address': 'a', 'change': {'actions': ['no-op']}},
            {'mode': 'managed', 'address': 'b', 'change': {'actions': ['create']}}]}))
        plan = summarize(self.logs)['plan']
        self.assertEqual(plan['managed_owners'], 2)
        self.assertEqual(plan['changed'], [{'address': 'b', 'actions': ['create']}])


if __name__ == '__main__':
    unittest.main()
