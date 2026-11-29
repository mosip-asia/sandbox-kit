"""A cancelled guarded step stops its child gracefully, once, and keeps waiting so the guard can be released."""
from pathlib import Path
import signal
import subprocess
import sys
import textwrap
import time
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import with_guard

CHILD = textwrap.dedent('''
    import signal, sys, time
    count = [0]
    def handler(signum, frame):
        count[0] += 1
    signal.signal(signal.SIGINT, handler)
    print('ready', flush=True)
    deadline = time.time() + 3
    while time.time() < deadline and count[0] == 0:
        time.sleep(0.05)
    time.sleep(0.6)                      # a second interrupt, if any, would arrive in this window
    print('interrupts=%d' % count[0], flush=True)
''')


class ForwarderTests(unittest.TestCase):
    def test_the_child_gets_exactly_one_interrupt_even_if_cancel_signals_twice_and_it_exits_cleanly(self):
        child = subprocess.Popen([sys.executable, '-c', CHILD], stdout=subprocess.PIPE, text=True, start_new_session=True)
        self.assertEqual(child.stdout.readline().strip(), 'ready')
        holder = {'child': child}
        handle = with_guard.forwarder(holder)
        handle(signal.SIGINT, None)      # GitHub's first signal
        handle(signal.SIGTERM, None)     # and its second, 7.5 seconds later
        handle(signal.SIGTERM, None)
        output = child.stdout.read()
        child.wait(timeout=10)
        self.assertIn('interrupts=1', output)
        self.assertEqual(child.returncode, 0)
        self.assertTrue(holder['forwarded'])

    def test_no_child_or_a_finished_child_is_a_no_op(self):
        with_guard.forwarder({})(signal.SIGTERM, None)
        done = subprocess.Popen([sys.executable, '-c', 'pass'], start_new_session=True)
        done.wait()
        holder = {'child': done}
        with_guard.forwarder(holder)(signal.SIGINT, None)
        self.assertNotIn('forwarded', holder)

    def test_the_wrapper_records_the_run_identity_and_installs_the_handlers_before_the_child_starts(self):
        source = (KIT / 'scripts/operations/with_guard.py').read_text()
        for key in ('GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT', 'GITHUB_REPOSITORY'):
            self.assertIn(key, source)
        self.assertLess(source.index('signal.signal(number, handler)'), source.index('subprocess.Popen(command'))
        self.assertLess(source.index("holder['child'] = child"), source.index('result = child.wait()'))

    def test_the_guard_records_the_identity_terraform_writes_as_who_in_its_locks(self):
        import getpass, socket
        who = with_guard.terraform_who()
        self.assertEqual(who.split('@', 1)[1], socket.gethostname())
        self.assertEqual(who.split('@', 1)[0], getpass.getuser())
        source = (KIT / 'scripts/operations/with_guard.py').read_text()
        self.assertIn('"terraform_who": terraform_who()', source)
        self.assertIn('"runner_name": os.environ.get("RUNNER_NAME")', source)       # maps the guard to exactly one job of the run


class StrandedLock(unittest.TestCase):
    """A lock without its guard has no provable owner, so a failed command that leaves its own state lock keeps the guard with it.

    REAL: with_guard.main and the child process. SIMULATED: the AWS CLI."""
    def run_guarded(self, exit_code, locks=(), listing_fails=False, unreadable=False):
        import io, json, os
        from unittest import mock
        import kit_environments as ke
        names, config = ke.identifiers('hackathon-small'), ke.load()
        lock_who = {names['state_prefix'] + '/' + layer + '/terraform.tfstate.tflock': who for layer, who in locks}
        calls = []

        def aws(argv, **kwargs):
            words = argv[1:]
            calls.append(words[:2])

            def value(flag):
                return words[words.index(flag) + 1]
            done = lambda code=0, out='': subprocess.CompletedProcess(argv, code, out, 'simulated failure' if code else '')
            if words[1] == 'put-object':
                return done(out=json.dumps({'ETag': '"e"'}))
            if words[1] == 'list-objects-v2':
                if listing_fails:
                    return done(1)
                return done(out=json.dumps({'Contents': [{'Key': key} for key in lock_who if key == value('--prefix')]}))
            if words[1] == 'get-object':
                if unreadable:
                    return done(1)
                Path(words[-1]).write_text(json.dumps({'Who': lock_who[value('--key')]}))
                return done()
            return done()
        argv = ['with_guard.py', '--oidc-role-arn', ke.operation_scope('hackathon-small')['role_arn'], '--account', config['aws']['account_id'],
                '--region', config['aws']['region'], '--bucket', config['aws']['state_bucket'], '--scope', 'environment', '--identity', 'hackathon-small',
                '--', sys.executable, '-c', 'raise SystemExit(%d)' % exit_code]
        previous = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM)}
        try:
            with mock.patch.object(sys, 'argv', argv), mock.patch.object(with_guard, 'session', return_value=(dict(os.environ), ['aws'])), \
                    mock.patch.object(with_guard.subprocess, 'run', side_effect=aws), mock.patch('sys.stdout', io.StringIO()) as output:
                code = with_guard.main()
        finally:
            for number, handler in previous.items():
                signal.signal(number, handler)
        return code, ['s3api', 'delete-object'] in calls, ['s3api', 'list-objects-v2'] in calls, output.getvalue()

    def test_a_failed_command_that_left_its_own_lock_keeps_the_guard(self):
        mine = with_guard.terraform_who()
        for layer in ('machines', 'platform', 'mosip'):
            code, released, _, output = self.run_guarded(1, locks=[(layer, mine)])
            self.assertEqual((code, released), (1, False), layer)
            self.assertIn('Guard retained', output)

    def test_a_failed_command_with_no_lock_or_only_someone_elses_releases_the_guard(self):
        for locks in ((), [('platform', 'other@host')]):
            code, released, listed, _ = self.run_guarded(1, locks=locks)
            self.assertEqual((code, released, listed), (1, True, True), locks)

    def test_an_unreadable_listing_or_lock_keeps_the_guard(self):
        self.assertFalse(self.run_guarded(1, listing_fails=True)[1])
        self.assertFalse(self.run_guarded(1, locks=[('mosip', 'other@host')], unreadable=True)[1])

    def test_a_successful_command_is_released_as_before_without_looking_for_locks(self):
        self.assertEqual(self.run_guarded(0, listing_fails=True)[:3], (0, True, False))


if __name__ == '__main__':
    unittest.main()
