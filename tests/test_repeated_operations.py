"""Pause, resume and verification repeated over one deployment, days after its deploy authorization expired.

REAL: each later run's authorization, chain_capacity_lifecycle_review, chain_gate, reference_stages.lifecycle_plan, chain_plan_evidence, chain_apply with its single-use
claim, both profiles' host stop/start code, chain state and its history check, deployment_lifecycle.settle_open, and chain_verify.verify with its approval and command window.
SIMULATED: S3, the EC2 instances (an in-memory power state that the real stop/start calls change), and for verification the retained bundle, Terraform and the
workload checks."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
for folder in ('tests', 'scripts/operations', 'scripts/implementation'):
    sys.path.insert(0, str(KIT / folder))

import chain_apply
import chain_capacity_lifecycle_review
import chain_gate
import chain_mark
import chain_plan_evidence
import chain_stage_output
import chain_state_store
import chain_verify
import deployment_lifecycle as lifecycle
import kit_environments as ke
import profile_capacity
import reference_capacity
import reference_stages
import review_preparation
import workflow_graph
from kit_machines import environment as machines_environment, environment_vms
from test_deployment_lifecycle import (CHAIN, CONFIG, DEPLOY_SHA, FIRST, HACKATHON, LATER_SHA, NOW, RDI, REF, REPOSITORY, SECOND, Deployment, Interrupted)

ACTORS = {FIRST: 'deployer', SECOND: 'colleague'}


from test_deployment_lifecycle import setUpModule, tearDownModule  # noqa: F401  the operators these deployments are worked on by

class Machines:
    """The environment's hosts: their inventory as capacity retained it, and their power state as the AWS calls change it."""
    def __init__(self, environment):
        registered = machines_environment(environment, CONFIG)
        self.environment, hosts, self.hosts, number = environment, {}, {}, 0
        label = reference_capacity.REF['label'] if registered['profile'] == 'rdi-reference' else environment + '-sandbox-kit'
        for group_name, group in sorted(environment_vms(registered['profile'], registered['size']).items()):
            for index in range(1, int(group.get('count', 1)) + 1):
                number += 1
                disks, blocks = {}, [{'Ebs': {'VolumeId': 'vol-%017x' % (1000 + number)}}]
                for disk_name, spec in sorted(group['data_disks'].items()):
                    volume = 'vol-%017x' % (number * 100 + len(disks) + 1)
                    disks[disk_name] = {'volume_id': volume, 'size_gib': spec['size_gib'], 'encrypted': True, 'retained': True}
                    blocks.append({'Ebs': {'VolumeId': volume}})
                identity, address = 'i-%017x' % number, '10.0.3.%d' % (10 + number)
                hosts['%s-%s-%d' % (environment, group_name, index)] = {
                    'id': identity, 'roles': group['roles'], 'instance_type': group['instance_type'], 'root_disk_gib': group['root_disk_gib'],
                    'public_ipv4': False, 'private_ip': address, 'data_disks': disks}
                self.hosts[identity] = {'InstanceId': identity, 'PrivateIpAddress': address, 'BlockDeviceMappings': blocks, 'State': {'Name': 'running'},
                                        'Tags': [{'Key': 'created-by-sandbox-kit', 'Value': 'true'}, {'Key': 'sandbox-kit-environment', 'Value': label},
                                                 {'Key': 'KitEnvironment', 'Value': environment}]}
        self.inventory = json.dumps({'vm_count': len(hosts), 'hosts': hosts}).encode()
        self.calls, self.die_after = [], None

    def describe(self, ids):
        return {'Reservations': [{'Instances': [self.hosts[i] for i in ids]}]}

    def states(self):
        return sorted({host['State']['Name'] for host in self.hosts.values()})

    def commands(self, work):
        machines = self

        class Commands:
            environment = self.environment

            def __init__(self):
                self.work = work

            def invoke(self, phase, argv, timeout=None, **kwargs):
                if 'wait' in argv:
                    return b''
                operation = argv[argv.index('ec2') + 1]
                if operation == 'describe-instances':
                    wanted = [a.split('Values=')[1].split(',') for a in argv if a.startswith('Name=instance-state-name')][0]
                    return json.dumps({'Reservations': [{'Instances': [h for h in machines.hosts.values() if h['State']['Name'] in wanted]}]}).encode()
                ids = argv[argv.index('--instance-ids') + 1:]
                source, target = {'stop-instances': ('running', 'stopped'), 'start-instances': ('stopped', 'running')}[operation]
                machines.calls.append((operation, len(ids)))
                for identity in ids:
                    if machines.die_after == 0:
                        raise Interrupted()                    # the runner is lost with some hosts changed
                    if machines.die_after is not None:
                        machines.die_after -= 1
                    assert machines.hosts[identity]['State']['Name'] == source, 'asked to change a host that was not in the starting state'
                    machines.hosts[identity]['State'] = {'Name': target}
                return b'{}'
        return Commands()


class LaterRun(unittest.TestCase):
    def deployment(self, environment):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        deployment = Deployment(environment)
        self.machines = Machines(environment)
        self.days = 0
        return deployment

    def folder(self):
        path = Path(tempfile.mkdtemp(dir=self.root))
        os.chmod(path, 0o700)
        return path

    def authorize(self, deployment, action, actor):
        run_id = deployment.next_run()
        actions = deployment.actions(actor)
        record = lifecycle.operation_authorization(deployment.environment, CONFIG, stages={action: ['plan', action]}, run_id=run_id, actions=actions, now=NOW)
        deployment.store.create(record, {'actor': ACTORS[actor], 'repository': REPOSITORY, 'ref': REF, 'permitted': True}, NOW)
        return record['id'], actions

    def cycle(self, deployment, action, actor=SECOND, die_after=None):
        """One later pause or resume run, in the order of the existing review, plan and apply workflows."""
        operation, actions = self.authorize(deployment, action, actor)
        environment = deployment.environment
        found = lifecycle.read_deployment(environment, deployment.store)
        lifecycle.settle_open(environment, found, deployment.store, action)
        uploaded = {}

        def upload(directory, bucket, env, digest):
            uploaded.update({p.name: p.read_bytes() for p in Path(directory).iterdir()})
        with mock.patch.dict(os.environ, {'KIT_OPERATION_AUTHORIZATION_ID': operation, 'GITHUB_RUN_ID': operation[6:]}):
            built = chain_capacity_lifecycle_review.build(
                environment, CHAIN, action, actions=actions, config=CONFIG, store=deployment.store, inventory_reader=lambda: self.machines.inventory,
                describe=self.machines.describe, sources=[], uploader=upload, workdir=self.folder())
            bundle = self.folder()
            for name, raw in uploaded.items():
                (bundle / name).write_bytes(raw)
                (bundle / name).chmod(0o600)
            review = json.loads(uploaded['stage.json'])
            stage = review['stages']['capacity']
            local = str(bundle) + '/'                                      # on the runner the bundle is restored to its fixed folder
            stage['inventory']['path'] = local + 'inventory.json'
            for row in stage['bound_files']:
                row['path'] = row['path'].replace(review_preparation.BUNDLE, local)
            work = self.folder()
            planned = reference_stages.lifecycle_plan(stage, self.machines.commands(work))
            candidate = planned['capacity'] if 'capacity' in planned else planned
            (work / 'proposed-stage.json').write_text(json.dumps(dict(review, stages={'capacity': candidate}), indent=2) + '\n')
            retained = chain_plan_evidence.retain(environment, CHAIN, action, built['attempt'], work, store=deployment.store, review_stage='capacity')
            applying = self.folder()
            # as the apply workflow does: the review and plan digests the plan job retained
            chain_apply.prepare(environment, CHAIN, action, retained['review_sha256'], retained['plan_sha256'], NOW, applying, actions=actions, config=CONFIG,
                                store=deployment.store, action=action, review_stage='capacity')
        approved = json.loads((applying / 'approved-stage.json').read_bytes())['stages']['capacity']
        self.machines.die_after = die_after
        module = reference_capacity if environment == RDI else profile_capacity
        module.lifecycle(action, approved, self.machines.commands(self.folder()))
        chain_mark.mark(environment, CHAIN, action, built['attempt'], 'applied', store=deployment.store)
        return operation, retained

    def attempts(self, deployment, stage):
        return [history[-1] for history in deployment.state()['stages'].get(stage, [])]

class PauseAndResume(LaterRun):
    def test_twelve_pause_and_resume_cycles_by_alternating_operators(self):
        for environment, cycles in ((HACKATHON, 12), (RDI, 3)):
            with self.subTest(environment=environment):
                deployment = self.deployment(environment)
                for number in range(cycles):
                    actor = (FIRST, SECOND)[number % 2]
                    self.cycle(deployment, 'pause', actor)
                    self.assertEqual(self.machines.states(), ['stopped'])
                    self.cycle(deployment, 'resume', actor)
                    self.assertEqual(self.machines.states(), ['running'])
                self.assertEqual((self.attempts(deployment, 'pause'), self.attempts(deployment, 'resume')), (['applied'] * cycles, ['applied'] * cycles))
                self.assertEqual(deployment.owner()['chain_id'], CHAIN)
                deployment.state()                                     # the whole history still passes its integrity check

    def test_an_interrupted_pause_or_resume_is_completed_by_running_it_again_or_reversed(self):
        for environment in (HACKATHON, RDI):
            for action, second in (('pause', 'pause'), ('pause', 'resume'), ('resume', 'resume'), ('resume', 'pause')):
                with self.subTest(environment=environment, interrupted=action, next=second):
                    deployment = self.deployment(environment)
                    if action == 'resume':
                        self.cycle(deployment, 'pause')
                    with self.assertRaises(Interrupted):
                        self.cycle(deployment, action, die_after=1)
                    self.assertEqual(self.machines.states(), ['running', 'stopped'])
                    self.assertEqual(self.attempts(deployment, action)[-1], 'applying')
                    self.cycle(deployment, second)
                    self.assertEqual(self.machines.states(), ['stopped' if second == 'pause' else 'running'])
                    self.assertEqual(self.attempts(deployment, second)[-1], 'applied')

    def test_a_consumed_plan_cannot_be_applied_again(self):
        deployment = self.deployment(HACKATHON)
        operation, retained = self.cycle(deployment, 'pause')
        with self.assertRaises(chain_gate.GateRefused) as caught:
            chain_gate.authorize(HACKATHON, CHAIN, 'pause', 'pause', actions=deployment.actions(), config=CONFIG, store=deployment.store, operation=operation,
                                 review_sha256=retained['review_sha256'], plan_sha256=retained['plan_sha256'], review_issued_at=NOW)
        self.assertEqual(str(caught.exception), 'plan_required')
        self.assertEqual(self.attempts(deployment, 'pause'), ['applied'])

    def test_only_pause_and_resume_repeat(self):
        deployment = self.deployment(HACKATHON)
        for stage in ('capacity', 'mosip'):
            with self.subTest(stage=stage), self.assertRaises(ValueError):
                deployment.transition(stage, 2, 'planned')
        self.assertEqual(chain_state_store.ended('teardown'), ('failed', 'expired'))


class Verification(LaterRun):
    def retained_review(self, deployment):
        """The MOSIP review as the deploy run retained it, long expired."""
        document = b'{"resource_changes": []}'
        review = {'environment': deployment.environment, 'kit_revision': DEPLOY_SHA, 'expires_at': (NOW - dt.timedelta(days=43)).isoformat(),
                  'stages': {'mosip': {'approved': False, 'capacity_apply_allowed': False}}}
        files = {'stage.json': json.dumps(review).encode(), 'bundle.tar': b'sealed'}
        work = self.folder()
        for name, raw in files.items():
            (work / name).write_bytes(raw)
        chain_stage_output.retain(deployment.environment, CHAIN, 'mosip', 'plan', 1, work, list(files), store=self.with_head(deployment))
        planned = self.folder() / 'plan.json'
        planned.write_bytes(document)
        planned.chmod(0o600)
        return {name: hashlib.sha256(raw).hexdigest() for name, raw in files.items()}, \
            {'approved': False, 'capacity_apply_allowed': False, 'plan_path': str(planned), 'plan_json_path': str(planned),
             'plan_json_sha256': hashlib.sha256(document).hexdigest()}

    def with_head(self, deployment):
        original = deployment.s3.head_object

        def head(**kwargs):
            item = deployment.s3.objects[kwargs['Key']]
            return {**original(**kwargs), 'ContentLength': len(item['Body']), 'ServerSideEncryption': item['ServerSideEncryption'],
                    'SSEKMSKeyId': item['SSEKMSKeyId'], 'VersionId': item['VersionId']}
        deployment.s3.head_object = head
        return deployment.store

    def verify(self, deployment, digests, planned, sha=DEPLOY_SHA, workloads=99):
        with mock.patch.dict(os.environ, {'GITHUB_SHA': sha, 'KIT_OPERATION_GUARD': 'environment/' + deployment.environment}), \
                mock.patch('hosts_apply.extract'), mock.patch.object(reference_stages, 'prepare_bundle_tools'), \
                mock.patch.object(reference_stages, 'plan_stage', return_value={'mosip': planned}), \
                mock.patch.object(reference_stages, 'run_stages', return_value={'workload_verification': {'workloads': workloads}}):
            summary, _ = chain_verify.verify(deployment.environment, CHAIN, 1, digests['stage.json'], digests['bundle.tar'], self.folder(), store=deployment.store)
        return summary

    def run_summary(self, environment, verification):
        """What main() writes to the run summary for a stage runner result, through the real verify()."""
        deployment = self.deployment(environment)
        digests, planned = self.retained_review(deployment)
        summary = self.folder() / 'summary.md'
        arguments = ['chain_verify.py', '--environment', environment, '--chain-id', CHAIN, '--attempt', '1', '--review-sha256', digests['stage.json'],
                     '--bundle-sha256', digests['bundle.tar'], '--work', str(self.folder())]
        with mock.patch.dict(os.environ, {'GITHUB_SHA': DEPLOY_SHA, 'KIT_OPERATION_GUARD': 'environment/' + environment, 'GITHUB_STEP_SUMMARY': str(summary)}), \
                mock.patch.object(sys, 'argv', arguments), mock.patch('os.umask'), mock.patch('builtins.print'), \
                mock.patch.object(chain_verify.dispatch, 'authorization_store', return_value=deployment.store), \
                mock.patch('hosts_apply.extract'), mock.patch.object(reference_stages, 'prepare_bundle_tools'), \
                mock.patch.object(reference_stages, 'plan_stage', return_value={'mosip': planned}), \
                mock.patch.object(reference_stages, 'run_stages', return_value={} if verification is None else {'workload_verification': verification}):
            chain_verify.main()
        return summary.read_text()

    def test_the_run_summary_reports_the_verified_workloads_and_image_differences(self):
        text = self.run_summary(HACKATHON, {'workload_contract_verified': True, 'workloads': 51, 'runtime_accepted': False, 'image_comparison': {
            'different_count': 1, 'unavailable_count': 2, 'different_workloads': ['ida/ida-auth']}})
        self.assertIn('51 reviewed workloads are ready.', text)
        self.assertIn('1 workload image comparison(s) differed: ida/ida-auth. 2 could not be compared.', text)

    def test_the_run_summary_claims_nothing_that_was_not_reported(self):
        # The reference profile's verification reports no image comparison.
        text = self.run_summary(RDI, {'workload_contract_verified': True, 'workloads': 99, 'runtime_accepted': False})
        self.assertIn('99 reviewed workloads are ready.', text)
        self.assertNotIn('image', text)
        text = self.run_summary(RDI, None)
        self.assertIn('The number of ready workloads was not reported.', text)
        self.assertNotIn('reviewed workloads are ready', text)

    def test_verification_repeats_days_later_and_records_only_the_first_success_in_state(self):
        for environment in (HACKATHON, RDI):
            with self.subTest(environment=environment):
                deployment = self.deployment(environment)
                digests, planned = self.retained_review(deployment)
                self.assertTrue(self.verify(deployment, digests, planned)['first_verification'])
                chain_mark.mark(environment, CHAIN, 'mosip', 1, 'verified', store=deployment.store)
                writes = len(deployment.s3.writes)
                for _ in range(3):
                    summary = self.verify(deployment, digests, planned)
                    self.assertEqual((summary['first_verification'], summary['verification']['workloads']), (False, 99))
                self.assertEqual(len(deployment.s3.writes), writes)

    def test_verification_still_needs_the_deployed_commit_an_applied_attempt_and_ownership(self):
        deployment = self.deployment(HACKATHON)
        digests, planned = self.retained_review(deployment)
        with self.assertRaisesRegex(ValueError, 'at this commit'):
            self.verify(deployment, digests, planned, sha=LATER_SHA)
        deployment.ownership().release(authorization_id=CHAIN, **deployment.identity)
        with self.assertRaises(Exception):
            self.verify(deployment, digests, planned)


class Wiring(unittest.TestCase):
    def test_the_workflows_pause_and_resume_use_accept_a_later_operation(self):
        for name in ('capacity-lifecycle-review', 'capacity-plan', 'capacity-apply'):
            called = workflow_graph.load(KIT / '.github/workflows' / ('sandbox-kit-chain-%s.yml' % name))
            self.assertIn('operation_authorization_id', called.get('on', called.get('true'))['workflow_call']['inputs'], name)
            self.assertIn('KIT_OPERATION_AUTHORIZATION_ID', json.dumps(called['jobs']), name)

    def test_a_repeated_verification_neither_retains_nor_records_again(self):
        steps = workflow_graph.load(KIT / '.github/workflows/sandbox-kit-chain-cluster-verify.yml')['jobs']['verify']['steps']
        by_name = {step.get('name'): step for step in steps}
        self.assertIn('first_verification', by_name['Initialize backend and run no-change plan plus workload verification']['run'])
        for name in ('Retain sanitized verification evidence', 'Record MOSIP attempt as verified'):
            self.assertEqual(by_name[name]['if'], "steps.verification.outputs.first == 'true'", name)


if __name__ == '__main__':
    unittest.main()
