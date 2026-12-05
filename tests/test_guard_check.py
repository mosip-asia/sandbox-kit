"""REAL: guard_check (keys, listing interpretation, exit codes), the workflow text. SIMULATED: the aws CLI (a fake `run`)."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts/operations'))
sys.path.insert(0, str(ROOT / 'scripts/implementation'))
import guard_check as gc
import kit_environments as ke

ENV = ke.reference()['id']


def runner(present=(), fail=(), truncated=(), extra=()):
    def run(args, **kw):
        prefix = args[args.index('--prefix') + 1]
        if prefix in fail:
            return subprocess.CompletedProcess(args, 255, '', 'AccessDenied')
        rows = [{'Key': k} for k in list(present) + list(extra) if k.startswith(prefix)]
        page = {'Contents': rows} if rows else {}
        if prefix in truncated:
            page['NextToken'] = 'x'
        return subprocess.CompletedProcess(args, 0, json.dumps(page), '')
    return run


class GuardCheck(unittest.TestCase):
    def keys(self):
        return dict(gc.keys_for(ENV))

    def test_the_keys_are_the_guard_and_the_three_layer_locks(self):
        keys = self.keys()
        self.assertEqual(keys['guard'], 'guards/environments/' + ENV + '.lock')
        self.assertEqual(sorted(k for k in keys if k.startswith('lock:')), ['lock:machines', 'lock:mosip', 'lock:platform'])
        self.assertTrue(all(v.endswith('/terraform.tfstate.tflock') for k, v in keys.items() if k != 'guard'))

    def test_nothing_present_is_clean(self):
        report = gc.check(ENV, 'b', runner())
        self.assertEqual((report['clean'], report['errors'], set(report['checked'].values())), (True, [], {False}))

    def test_a_present_guard_or_lock_is_not_clean(self):
        for label, key in self.keys().items():
            report = gc.check(ENV, 'b', runner(present=[key]))
            self.assertFalse(report['clean'], label)
            self.assertTrue(report['checked'][label], label)

    def test_only_the_exact_key_counts_not_a_longer_key_with_the_same_prefix(self):
        key = self.keys()['guard']
        report = gc.check(ENV, 'b', runner(extra=[key + '.old']))
        self.assertTrue(report['clean'])

    def test_a_failed_or_truncated_listing_is_an_error_never_clean(self):
        for key in self.keys().values():
            for kwargs in ({'fail': [key]}, {'truncated': [key]}):
                report = gc.check(ENV, 'b', runner(**kwargs))
                self.assertFalse(report['clean'])
                self.assertEqual(len(report['errors']), 1)

    def test_exit_codes(self):
        import io
        from unittest import mock
        guard = self.keys()['guard']
        for run, code in ((runner(), 0), (runner(present=[guard]), 2), (runner(fail=[guard]), 3)):
            real = gc.present
            with mock.patch.object(gc, 'present', lambda bucket, key, _ignored=None, run_=run: real(bucket, key, run_)), mock.patch('sys.stdout', io.StringIO()):
                self.assertEqual(gc.main(['--environment', ENV, '--bucket', 'b']), code)


if __name__ == '__main__':
    unittest.main()
