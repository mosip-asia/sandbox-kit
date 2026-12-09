"""The shared VPN gateway is stopped only when no environment is deployed, and started again with its own address and its agent online."""
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import shared_gateway as sg

BASE, IID, ADDRESS = 'sandboxkit', 'i-0123456789abcdef0', '203.0.113.9'


def tags(**values):
    return [{'Key': key, 'Value': value} for key, value in values.items()]


class FakeAws:
    """One gateway instance, its Elastic IP and its SSM registration; each state change takes `delay` describe calls to show."""
    def __init__(self, state='running', delay=0, instances=None, online=True, address_instance=IID, address_ip=ADDRESS, ping_after=0):
        self.state, self.delay, self.pending, self.target = state, delay, 0, state
        self.extra = instances or []
        self.online, self.ping_after, self.pings = online, ping_after, 0
        self.address_instance, self.address_ip = address_instance, address_ip
        self.calls, self.fail = [], None

    def __call__(self, service, command, *arguments):
        self.calls.append((service, command) + arguments)
        if self.fail == command:
            raise RuntimeError('AccessDenied')
        if command == 'describe-instances':
            if self.pending:
                self.pending -= 1
                shown = self.state
            else:
                self.state = self.target
                shown = self.state
            rows = [{'InstanceId': IID, 'State': {'Name': shown}, 'Tags': tags(KitSharedBase=BASE, KitRole='wireguard'), 'PublicIpAddress': ADDRESS if shown == 'running' else None}] + self.extra
            return {'Reservations': [{'Instances': rows}]}
        if command == 'stop-instances':
            self.target, self.pending = 'stopped', self.delay
            self.state = 'stopping' if self.delay else 'stopped'
            return {}
        if command == 'start-instances':
            self.target, self.pending = 'running', self.delay
            self.state = 'pending' if self.delay else 'running'
            return {}
        if command == 'describe-addresses':
            return {'Addresses': [{'PublicIp': self.address_ip, 'InstanceId': self.address_instance, 'Tags': tags(KitSharedBase=BASE, KitRole='wireguard')}]}
        if command == 'describe-instance-information':
            self.pings += 1
            up = self.online and self.pings > self.ping_after
            return {'InstanceInformationList': [{'InstanceId': IID, 'PingStatus': 'Online' if up else 'ConnectionLost'}]}
        raise AssertionError(command)

    def commands(self):
        return [call[1] for call in self.calls]


def nothing(_seconds):
    pass


class Find(unittest.TestCase):
    def test_the_one_tagged_instance_is_found_and_a_missing_or_doubled_gateway_refuses(self):
        self.assertEqual(sg.find(FakeAws(), BASE)['id'], IID)
        with self.assertRaises(sg.Refused) as caught:
            sg.find(FakeAws(instances=[{'InstanceId': 'i-2', 'State': {'Name': 'running'}, 'Tags': tags(KitSharedBase=BASE, KitRole='wireguard')}]), BASE)
        self.assertEqual(caught.exception.code, 'gateway_ambiguous')
        with self.assertRaises(sg.Refused) as caught:
            sg.find(FakeAws(), 'other-base')
        self.assertEqual(caught.exception.code, 'gateway_not_found')

    def test_an_unreadable_gateway_is_a_fixed_refusal_not_a_leak(self):
        aws = FakeAws()
        aws.fail = 'describe-instances'
        with self.assertRaises(sg.Refused) as caught:
            sg.find(aws, BASE)
        self.assertEqual(caught.exception.code, 'gateway_unreadable')
        self.assertNotIn('AccessDenied', str(caught.exception))

    def test_an_instance_without_both_tags_is_not_the_gateway(self):
        aws = FakeAws(instances=[{'InstanceId': 'i-3', 'State': {'Name': 'running'}, 'Tags': tags(KitSharedBase=BASE)}])
        self.assertEqual(sg.find(aws, BASE)['id'], IID)


class Stop(unittest.TestCase):
    def test_a_running_gateway_is_stopped_and_waited_for(self):
        aws = FakeAws('running', delay=2)
        self.assertEqual(sg.stop(aws, BASE, nothing), {'id': IID, 'state': 'stopped'})
        self.assertEqual(aws.commands().count('stop-instances'), 1)
        self.assertEqual(aws.calls[[c[1] for c in aws.calls].index('stop-instances')][-1], IID)

    def test_a_stopped_gateway_is_left_alone(self):
        aws = FakeAws('stopped')
        self.assertEqual(sg.stop(aws, BASE, nothing)['state'], 'stopped')
        self.assertNotIn('stop-instances', aws.commands())

    def test_a_gateway_that_is_starting_is_not_stopped_halfway(self):
        aws = FakeAws('pending')
        with self.assertRaises(sg.Refused) as caught:
            sg.stop(aws, BASE, nothing)
        self.assertEqual(caught.exception.code, 'gateway_wrong_state')
        self.assertNotIn('stop-instances', aws.commands())

    def test_a_gateway_that_never_stops_times_out_with_a_fixed_code(self):
        aws = FakeAws('running', delay=10 ** 6)
        with self.assertRaises(sg.Refused) as caught:
            sg.stop(aws, BASE, nothing, seconds=30)
        self.assertEqual(caught.exception.code, 'gateway_not_settled')

    def test_the_only_instance_action_is_stop_never_terminate(self):
        aws = FakeAws('running')
        sg.stop(aws, BASE, nothing)
        self.assertTrue(set(aws.commands()) <= {'describe-instances', 'describe-addresses', 'stop-instances'})

    def test_a_gateway_without_its_own_address_is_not_stopped_because_it_would_come_back_elsewhere(self):
        for kwargs in ({'address_instance': 'i-other'}, {'address_ip': '203.0.113.99'}):
            aws = FakeAws('running', **kwargs)
            with self.assertRaises(sg.Refused) as caught:
                sg.stop(aws, BASE, nothing)
            self.assertEqual(caught.exception.code, 'gateway_address_mismatch')
            self.assertNotIn('stop-instances', aws.commands())

    def test_an_unreadable_address_leaves_the_gateway_running_with_a_fixed_code(self):
        aws = FakeAws('running')
        aws.fail = 'describe-addresses'
        with self.assertRaises(sg.Refused) as caught:
            sg.stop(aws, BASE, nothing)
        self.assertEqual(caught.exception.code, 'gateway_unreadable')
        self.assertNotIn('stop-instances', aws.commands())

    def test_an_already_stopped_gateway_needs_no_address_check(self):
        aws = FakeAws('stopped', address_instance='i-other')
        self.assertEqual(sg.stop(aws, BASE, nothing)['state'], 'stopped')


class Start(unittest.TestCase):
    def test_a_stopped_gateway_is_started_and_returned_only_when_address_and_agent_are_right(self):
        aws = FakeAws('stopped', delay=2, ping_after=2)
        self.assertEqual(sg.start(aws, BASE, nothing), {'id': IID, 'state': 'running', 'public_ip': ADDRESS})
        self.assertEqual(aws.commands().count('start-instances'), 1)
        self.assertGreaterEqual(aws.commands().count('describe-instance-information'), 3)

    def test_a_running_gateway_is_not_started_again(self):
        aws = FakeAws('running')
        self.assertEqual(sg.start(aws, BASE, nothing)['state'], 'running')
        self.assertNotIn('start-instances', aws.commands())

    def test_a_gateway_that_is_stopping_is_waited_for_then_started(self):
        aws = FakeAws('running', delay=2)
        aws('ec2', 'stop-instances', '--instance-ids', IID)
        aws.calls.clear()
        self.assertEqual(sg.start(aws, BASE, nothing)['state'], 'running')
        self.assertEqual(aws.commands().count('start-instances'), 1)

    def test_a_different_address_refuses_because_the_endpoint_would_change(self):
        for aws in (FakeAws('running', address_ip='198.51.100.1'), FakeAws('running', address_instance='i-other')):
            with self.assertRaises(sg.Refused) as caught:
                sg.start(aws, BASE, nothing)
            self.assertEqual(caught.exception.code, 'gateway_address_mismatch')

    def test_an_agent_that_never_comes_online_is_not_ready(self):
        aws = FakeAws('running', online=False)
        with self.assertRaises(sg.Refused) as caught:
            sg.start(aws, BASE, nothing, seconds=30)
        self.assertEqual(caught.exception.code, 'gateway_not_ready')

    def test_a_gateway_that_is_pending_is_waited_for_not_started_again(self):
        aws = FakeAws('stopped', delay=3)
        aws('ec2', 'start-instances', '--instance-ids', IID)
        aws.calls.clear()
        self.assertEqual(sg.start(aws, BASE, nothing)['state'], 'running')
        self.assertNotIn('start-instances', aws.commands())

    def test_a_start_after_a_stop_is_simply_a_new_start(self):
        aws = FakeAws('running', delay=2)
        sg.stop(aws, BASE, nothing)
        aws('ec2', 'start-instances', '--instance-ids', IID)                       # a concurrent start
        self.assertIn(sg.find(aws, BASE)['state'], ('pending', 'running'))           # the stop reported stopped at its moment; a later start is the next run's business

    def test_the_only_instance_action_is_start_never_run_or_terminate(self):
        aws = FakeAws('stopped')
        sg.start(aws, BASE, nothing)
        self.assertTrue(set(aws.commands()) <= {'describe-instances', 'start-instances', 'describe-addresses', 'describe-instance-information'})


class NoEnvironmentDeployed(unittest.TestCase):
    config = {'environments': {'a': {}, 'b': {}}}

    def test_every_registered_environment_must_be_none_or_released(self):
        sg.require_none_deployed(self.config, lambda environment, config: 'released')
        sg.require_none_deployed(self.config, lambda environment, config: 'none')

    def test_a_held_environment_keeps_the_gateway_running(self):
        with self.assertRaises(sg.Refused) as caught:
            sg.require_none_deployed(self.config, lambda environment, config: 'held' if environment == 'b' else 'released')
        self.assertEqual(caught.exception.code, 'environment_deployed')

    def test_an_environment_that_cannot_be_read_counts_as_deployed_and_an_odd_answer_too(self):
        def broken(environment, config):
            raise ValueError('secret detail')
        with self.assertRaises(sg.Refused) as caught:
            sg.require_none_deployed(self.config, broken)
        self.assertEqual(caught.exception.code, 'environment_unreadable')
        self.assertNotIn('secret', str(caught.exception))
        with self.assertRaises(sg.Refused):
            sg.require_none_deployed(self.config, lambda environment, config: 'unknown')


class Cli(unittest.TestCase):
    def run_main(self, mode, aws, read_other=None, in_flight=lambda repository, run: []):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {'GITHUB_OUTPUT': str(Path(directory) / 'out')}), \
                mock.patch('sys.stdout', new=io.StringIO()) as stdout:
            code = sg.main([mode], aws=aws, read_other=read_other, sleep=nothing, in_flight=in_flight)
            out = Path(directory, 'out').read_text() if Path(directory, 'out').exists() else ''
        return code, stdout.getvalue(), out

    def test_stop_reads_every_environment_before_touching_the_gateway(self):
        aws, seen = FakeAws('running'), []
        def held(environment, config):
            seen.append(environment)
            return 'held'
        code, output, _ = self.run_main('stop', aws, held)
        self.assertEqual(code, 1)
        self.assertIn('environment_deployed', output)
        self.assertEqual(aws.calls, [])
        self.assertTrue(seen)

    def test_stop_and_start_write_the_gateway_state_for_the_workflow(self):
        code, _, out = self.run_main('stop', FakeAws('running'), lambda environment, config: 'released')
        self.assertEqual((code, out), (0, 'gateway=stopped\n'))
        code, _, out = self.run_main('start', FakeAws('stopped'))
        self.assertEqual((code, out), (0, 'gateway=running\n'))

    def test_a_deploy_under_way_keeps_the_gateway_running_and_the_run_green(self):
        aws, asked = FakeAws('running'), []
        def in_flight(repository, run):
            asked.append((repository, run))
            return ['123']
        code, output, out = self.run_main('stop', aws, lambda environment, config: 'released', in_flight)
        self.assertEqual((code, out), (0, 'gateway=kept-running\n'))
        self.assertIn('stays running', output)
        self.assertEqual(aws.calls, [])                                          # not even a describe: nothing was touched
        self.assertEqual(len(asked), 1)

    def test_runs_that_cannot_be_listed_leave_the_gateway_running_and_fail_the_run(self):
        def unreadable(repository, run):
            raise sg.Refused('runs_unreadable')
        aws = FakeAws('running')
        code, output, _ = self.run_main('stop', aws, lambda environment, config: 'released', unreadable)
        self.assertEqual(code, 1)
        self.assertIn('runs_unreadable', output)
        self.assertEqual(aws.calls, [])

    def test_a_deploy_is_never_asked_about_when_an_environment_is_deployed(self):
        asked = []
        code, output, _ = self.run_main('stop', FakeAws('running'), lambda environment, config: 'held', lambda r, n: asked.append(1) or [])
        self.assertEqual((code, asked), (1, []))

    def test_release_after_a_deploy_that_ended_without_an_environment_stops_the_gateway(self):
        code, _, out = self.run_main('release', FakeAws('running'), lambda environment, config: 'none')
        self.assertEqual((code, out), (0, 'gateway=stopped\n'))

    def test_release_leaves_the_gateway_running_and_the_job_green_when_an_environment_is_deployed(self):
        asked = []
        aws = FakeAws('running')
        code, output, out = self.run_main('release', aws, lambda environment, config: 'held', lambda r, n: asked.append(1) or [])
        self.assertEqual((code, out, aws.calls, asked), (0, 'gateway=kept-running\n', [], []))
        self.assertIn('an environment is deployed', output)

    def test_release_still_refuses_when_an_environment_cannot_be_read_or_the_runs_cannot_be_listed(self):
        def unreadable(environment, config):
            raise OSError('denied')
        self.assertEqual(self.run_main('release', FakeAws('running'), unreadable)[0], 1)
        def runs(repository, run):
            raise sg.Refused('runs_unreadable')
        self.assertEqual(self.run_main('release', FakeAws('running'), lambda e, c: 'none', runs)[0], 1)

    def test_release_keeps_the_gateway_for_another_deploy_that_is_under_way(self):
        code, _, out = self.run_main('release', FakeAws('running'), lambda e, c: 'none', lambda r, n: ['9'])
        self.assertEqual((code, out), (0, 'gateway=kept-running\n'))

    def test_stop_is_still_strict_about_a_deployed_environment(self):
        self.assertEqual(self.run_main('stop', FakeAws('running'), lambda e, c: 'held')[0], 1)

    def test_state_only_reads(self):
        aws = FakeAws('running')
        code, _, out = self.run_main('state', aws)
        self.assertEqual((code, out), (0, 'gateway=running\n'))
        self.assertEqual(aws.commands(), ['describe-instances'])


class DeploysInFlight(unittest.TestCase):
    def runner(self, by_status, code=0):
        calls = []
        def run(command, **kwargs):
            calls.append(command)
            status = command[command.index('--paginate') + 1].split('status=')[1].split('&')[0]
            return mock.Mock(returncode=code, stdout=by_status.get(status, ''))
        return run, calls

    def test_only_the_orchestrators_deploy_and_start_runs_other_than_this_one_count_in_all_four_waiting_states(self):
        run, calls = self.runner({'in_progress': '11 Orchestrator | deploy | hackathon-small\n12 Orchestrator | destroy | hackathon-small\n99 Orchestrator | deploy | x',
                                  'queued': '13 Orchestrator | deploy | rdi-reference', 'waiting': '14 Orchestrator | status | rdi-reference',
                                  'pending': '15 Orchestrator | start | hackathon-small\n16 Orchestrator | deploy-x | hackathon-small\n17 Something | deploy | a'})
        self.assertEqual(sg.deploys_in_flight('o/r', '99', run), ['11', '13', '15'])
        self.assertEqual(sorted(c[c.index('--paginate') + 1].split('status=')[1].split('&')[0] for c in calls), ['in_progress', 'pending', 'queued', 'waiting'])
        self.assertTrue(all('sandbox-kit-orchestrator.yml' in c[c.index('--paginate') + 1] and c[c.index('--paginate') + 1].startswith('repos/o/r/') for c in calls))

    def test_a_profile_name_with_a_bar_in_it_still_counts_as_a_deploy_in_flight(self):
        run, _ = self.runner({'queued': '21 Orchestrator | deploy | odd | name'})
        self.assertEqual(sg.deploys_in_flight('o/r', '1', run), ['21'])

    def test_the_run_title_it_matches_is_the_orchestrators_run_name(self):
        orchestrator = (KIT / '.github/workflows/sandbox-kit-orchestrator.yml').read_text()
        self.assertIn("run-name: Orchestrator | ${{ inputs.operation }} | ${{ inputs.profile }}", orchestrator)

    def test_nothing_in_flight_is_an_empty_list(self):
        self.assertEqual(sg.deploys_in_flight('o/r', '1', self.runner({})[0]), [])

    def test_a_failed_listing_is_a_fixed_refusal_not_a_guess(self):
        for failing in (self.runner({}, code=1)[0], mock.Mock(side_effect=OSError('no gh')), mock.Mock(side_effect=sg.subprocess.TimeoutExpired('gh', 60))):
            with self.assertRaises(sg.Refused) as caught:
                sg.deploys_in_flight('o/r', '1', failing)
            self.assertEqual(caught.exception.code, 'runs_unreadable')


class TheExporterEndpointFlag(unittest.TestCase):
    def test_an_instance_with_its_own_address_keeps_its_endpoint_and_an_unreadable_answer_means_refresh(self):
        import export_wireguard_peer as exporter
        self.assertTrue(exporter.endpoint_is_stable(lambda *a: {'Addresses': [{'PublicIp': '1.2.3.4'}]}, 'i-1'))
        self.assertFalse(exporter.endpoint_is_stable(lambda *a: {'Addresses': []}, 'i-1'))
        def broken(*a):
            raise RuntimeError('denied')
        self.assertFalse(exporter.endpoint_is_stable(broken, 'i-1'))


class TheGuardWrapperKeepsTheOidcRequest(unittest.TestCase):
    def test_the_environment_a_guarded_command_inherits_keeps_the_token_request_the_stop_needs(self):
        import aws_session
        env = {'GITHUB_ACTIONS': 'true', 'ACTIONS_ID_TOKEN_REQUEST_URL': 'https://token.invalid/?a=b', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN': 't', 'AWS_PROFILE': 'p', 'PATH': os.environ.get('PATH', '')}
        args = mock.Mock(profile='', oidc_role_arn='arn:aws:iam::123456789012:role/r', account='123456789012', region='eu-west-1')
        identity = b'{"Account": "123456789012", "Arn": "arn:aws:sts::123456789012:assumed-role/r/s"}'
        with mock.patch.dict(os.environ, env, clear=True), mock.patch('subprocess.check_output', return_value=identity):
            inherited, _ = aws_session.session(args)
        self.assertEqual((inherited['ACTIONS_ID_TOKEN_REQUEST_URL'], inherited['ACTIONS_ID_TOKEN_REQUEST_TOKEN']), ('https://token.invalid/?a=b', 't'))
        self.assertNotIn('AWS_PROFILE', inherited)


WORKFLOWS = KIT / '.github/workflows'


def job_block(text, name, following):
    return text.split('\n  %s:\n' % name, 1)[1].split('\n  %s:\n' % following, 1)[0]


class GatewayWorkflow(unittest.TestCase):
    gateway = (WORKFLOWS / 'sandbox-kit-shared-gateway.yml').read_text()
    orchestrator = (WORKFLOWS / 'sandbox-kit-orchestrator.yml').read_text()

    def test_it_is_called_never_dispatched_and_takes_only_start_or_stop(self):
        self.assertIn('  workflow_call:', self.gateway)
        self.assertNotIn('workflow_dispatch', self.gateway)
        self.assertNotIn('secrets:', self.gateway)
        self.assertIn("inputs.action == 'start' || inputs.action == 'stop'", self.gateway)

    def test_the_change_runs_under_the_shared_role_the_shared_guard_and_the_branch_head_check(self):
        self.assertIn('shared_identifiers', self.gateway)
        self.assertIn('--scope shared', self.gateway)
        self.assertEqual(self.gateway.count('scripts/operations/branch_head.py'), 2)       # before the credentials, and again inside the guard
        self.assertIn('branch_head.py -- python3 scripts/operations/shared_gateway.py "$ACTION"', self.gateway)
        self.assertNotIn('concurrency:', self.gateway)                                         # a waiting job in a group is cancelled by a newer one; the guard serializes instead
        self.assertIn('-ne 75', self.gateway)                                                  # a busy shared guard is retried, not failed at once
        self.assertIn('seq 1 20', self.gateway)
        self.assertIn('actions: read', self.gateway)                                            # to list the deploys in flight
        self.assertIn('timeout-minutes: 45', self.gateway)
        self.assertIn('verify-authorized-actor', self.gateway)
        self.assertNotIn('setup-terraform', self.gateway)                                   # it runs no Terraform: instance state only
        self.assertNotIn('terraform plan', self.gateway)
        self.assertNotIn('terraform apply', self.gateway)

    def test_a_deploy_that_ends_without_taking_ownership_releases_the_gateway_again(self):
        release = self.orchestrator.split('\n  end_shared_gateway_release:\n', 1)[1].split('\n  end_shared_gateway:\n', 1)[0]
        self.assertIn('always()', release)
        self.assertIn("(inputs.operation == 'start' || inputs.operation == 'deploy')", release)
        self.assertIn("needs.start.result != 'success'", release)                           # any end but a taken ownership: failed, skipped or cancelled
        self.assertIn('needs: [start, resolve_profile]', release)
        self.assertIn('action: release', release)
        self.assertIn("inputs.action == 'release'", self.gateway)
        self.assertIn('if [ "$attempt" -lt 20 ]; then sleep 30; fi', self.gateway)

    def test_deploy_starts_the_gateway_before_ownership_and_destroy_stops_it_after_the_release(self):
        start = job_block(self.orchestrator, 'shared_gateway_start', 'tls_prepare')
        self.assertIn("(inputs.operation == 'start' || inputs.operation == 'deploy')", start)
        self.assertIn('sandbox-kit-shared-gateway.yml', start)
        self.assertIn('action: start', start)
        self.assertIn('needs: [authorize_start, shared_document, resolve_profile]', start)      # the document reconcile and the gateway start both take the shared guard, so one waits for the other
        chain = job_block(self.orchestrator, 'start', 'artifact_prepare')
        self.assertIn('shared_gateway_start', chain.split('needs:', 1)[1].split('\n', 1)[0])
        stop = job_block(self.orchestrator, 'end_shared_gateway', 'destroy_check')
        self.assertIn('action: stop', stop)
        self.assertIn('needs: [end_release, resolve_profile]', stop)
        self.assertIn("needs.end_release.result == 'success'", stop)
        self.assertIn("inputs.operation == 'destroy' || inputs.operation == 'teardown-interrupted-chain'", stop)

    def test_the_hand_dispatched_control_is_the_way_back_when_a_stop_failed(self):
        control = (WORKFLOWS / 'sandbox-kit-shared-gateway-control.yml').read_text()
        self.assertIn('workflow_dispatch:', control)
        self.assertIn('uses: ./.github/workflows/sandbox-kit-shared-gateway.yml', control)
        self.assertIn('action: ${{ inputs.action }}', control)
        self.assertEqual(control.count('uses: ./.github/workflows/'), 1)                     # one reusable workflow, nothing else is called
        self.assertIn('uses: ./.github/actions/verify-authorized-actor', control)
        self.assertIn('needs: [authorize]', control)
        self.assertNotIn('secrets:', control)
        teardown = (KIT / 'docs/Teardown-and-Destroy.md').read_text()
        self.assertIn('Sandbox Kit shared VPN gateway control', teardown)

    def test_only_deploy_and_the_two_teardowns_touch_the_gateway(self):
        users = [line for line in self.orchestrator.split('\n') if 'sandbox-kit-shared-gateway.yml' in line]
        self.assertEqual(len(users), 3)                                         # the start, the release after a deploy that never took ownership, the stop after a destroy
        for other in sorted(WORKFLOWS.glob('*.yml')):
            if other.name not in ('sandbox-kit-orchestrator.yml', 'sandbox-kit-shared-gateway.yml', 'sandbox-kit-shared-gateway-control.yml'):
                self.assertNotIn('sandbox-kit-shared-gateway.yml', other.read_text(), other.name)
                self.assertNotIn('shared_gateway.py', other.read_text(), other.name)


if __name__ == '__main__':
    unittest.main()
