import contextlib
import datetime as dt
import io
import json
from pathlib import Path
import subprocess
import sys
import types
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))

import chain_stage_output
import chain_store_aws_cli
import seed_window_wait as sw

NOW = dt.datetime(2026, 11, 21, 12, 0, tzinfo=dt.timezone.utc)


class WaitTests(unittest.TestCase):
    def test_it_waits_exactly_until_ten_minutes_and_a_margin_after_the_receipt(self):
        slept = []
        waited = sw.wait(NOW - dt.timedelta(minutes=3), now=NOW, sleep=slept.append)
        self.assertEqual(slept, [7 * 60 + 60])
        self.assertEqual(waited, dt.timedelta(minutes=8))

    def test_an_old_receipt_needs_no_wait_and_never_sleeps(self):
        slept = []
        self.assertEqual(sw.wait(NOW - dt.timedelta(minutes=30), now=NOW, sleep=slept.append), dt.timedelta(0))
        self.assertEqual(slept, [])

    def test_the_window_the_review_will_demand_is_satisfied_after_the_wait(self):
        written = NOW - dt.timedelta(minutes=2)
        after = NOW + sw.remaining(written, NOW)
        self.assertLessEqual(written + dt.timedelta(minutes=10), after)   # seed window end <= now, as masterdata_window requires

    def test_a_future_dated_or_zoneless_receipt_is_refused(self):
        with self.assertRaises(ValueError):
            sw.wait(NOW + dt.timedelta(hours=1), now=NOW, sleep=lambda s: None)
        with self.assertRaises(ValueError):
            sw.wait(dt.datetime(2026, 11, 21, 12, 0), now=NOW, sleep=lambda s: None)

    def test_a_wait_beyond_the_limit_is_refused(self):
        with self.assertRaises(ValueError):
            sw.wait(NOW + dt.timedelta(minutes=4, seconds=59) + dt.timedelta(minutes=15), now=NOW, sleep=lambda s: None)


class ThroughTheRealAdapter(unittest.TestCase):
    """Chain 45151836190: the MOSIP review failed with `'str' object has no attribute 'tzinfo'`, because the real adapter returns LastModified as the CLI's string.
    REAL: ChainStoreAwsCli (its JSON parsing and error handling), chain_stage_output.modified, seed_window_wait.main and .wait. SIMULATED: the `aws` process."""
    def store(self, last_modified, returncode=0, stderr=b''):
        def run(command, **kw):
            assert 'head-object' in command, command
            body = json.dumps({'LastModified': last_modified, 'ContentLength': 5}).encode()
            return subprocess.CompletedProcess(command, returncode, body if not returncode else b'', stderr)
        client = chain_store_aws_cli.ChainStoreAwsCli('ap-south-1', run=run)
        return types.SimpleNamespace(client=client, bucket='bucket', account_id='123456789012')

    def modified(self, value):
        return chain_stage_output.modified('sandboxkit', 'chain-1', 'platform', 'deploy', 1, 'platform-first-initialization.json', store=self.store(value))

    def test_every_form_the_adapter_can_return_is_read_as_the_same_utc_instant(self):
        expected = dt.datetime(2026, 11, 23, 8, 0, 12, tzinfo=dt.timezone.utc)
        for value in ('2026-11-23T08:00:12+00:00', '2026-11-23T08:00:12Z', '2026-11-23T13:30:12+05:30', 'Mon, 23 Nov 2026 08:00:12 GMT', ' 2026-11-23T08:00:12+00:00 '):
            with self.subTest(value=value):
                self.assertEqual(self.modified(value), expected)
                self.assertEqual(self.modified(value).tzinfo, dt.timezone.utc)

    def test_a_time_without_a_zone_or_that_is_not_a_time_is_refused(self):
        for value in ('2026-11-23T08:00:12', 'not a time', '', None, 12345, ['2026-11-23T08:00:12Z']):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.modified(value)

    def test_the_failing_path_end_to_end_the_wait_receives_the_receipt_time_read_through_the_adapter(self):
        """seed_window_wait.main: store -> real adapter -> modified -> wait. `wait` itself is replaced so nothing sleeps; it must receive the instant the adapter's string names."""
        seen, out = [], io.StringIO()
        with mock.patch('chain_authorization_dispatch.authorization_store', return_value=self.store('2026-11-23T08:00:12+00:00')), mock.patch('kit_environments.load', return_value={}), \
                mock.patch.object(sw, 'wait', side_effect=lambda written: seen.append(written) or dt.timedelta(0)), contextlib.redirect_stdout(out):
            sw.main(['--environment', 'sandboxkit', '--chain-id', 'chain-1', '--platform-attempt', '1'])
        self.assertEqual(seen, [dt.datetime(2026, 11, 23, 8, 0, 12, tzinfo=dt.timezone.utc)])
        self.assertIn('waited 0 seconds', out.getvalue())

    def test_main_fails_closed_with_a_readable_reason_when_the_time_is_not_a_time(self):
        with mock.patch('chain_authorization_dispatch.authorization_store', return_value=self.store('whenever')), mock.patch('kit_environments.load', return_value={}), \
                mock.patch.object(sw, 'wait', side_effect=AssertionError('must not wait')), contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
            sw.main(['--environment', 'sandboxkit', '--chain-id', 'chain-1', '--platform-attempt', '1'])
        self.assertIn('ValueError: The retained output time is not readable', err.getvalue())

    def test_a_failed_read_still_fails_closed_with_the_adapters_fixed_code(self):
        store = self.store('2026-11-23T08:00:12Z', returncode=255, stderr=b'An error occurred (AccessDenied) when calling the HeadObject operation')
        with self.assertRaises(RuntimeError) as caught:
            chain_stage_output.modified('sandboxkit', 'chain-1', 'platform', 'deploy', 1, 'platform-first-initialization.json', store=store)
        self.assertEqual(caught.exception.code, 'AccessDenied')


if __name__ == '__main__':
    unittest.main()
