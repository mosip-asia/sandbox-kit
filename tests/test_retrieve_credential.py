"""The credential file: written once, owner-only, outside the repository, and the password is in no output."""
import contextlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import retrieve_credential as rc

PASSWORD = 'Z' * 40


def reader(environment, chain_id, config=None):
    return {'chain_id': chain_id}, PASSWORD


class Retrieve(unittest.TestCase):
    def run_main(self, *args, read=reader):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = rc.main(list(args), reader=read)
        return code, out.getvalue(), err.getvalue()

    def test_the_file_holds_the_credential_with_owner_only_access_and_the_screen_does_not(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'cred.txt')
            code, out, err = self.run_main('--environment', 'hackathon-small', '--chain-id', 'chain-123456', '--output', str(path))
            self.assertEqual(code, 0, err)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            text = path.read_text()
            self.assertIn('password=' + PASSWORD, text)
            self.assertIn('username=admin', text)
            self.assertIn('https://iam.hackathon-small.', text)
            summary = json.loads(out)
            self.assertEqual(summary['password_length'], 40)
            self.assertNotIn(PASSWORD, out + err)

    def test_an_existing_file_a_missing_folder_and_a_path_in_the_repository_are_refused_before_anything_is_read(self):
        calls = []
        def spy(*a, **k):
            calls.append(1)
            return reader(*a, **k)
        with tempfile.TemporaryDirectory() as directory:
            existing = Path(directory, 'x')
            existing.write_text('keep')
            for target in (existing, Path(directory, 'missing', 'x'), KIT / 'README.md', KIT / 'docs' / 'new.txt', Path(directory, 'link')):
                if target.name == 'link':
                    target.symlink_to(existing)
                code, out, err = self.run_main('--environment', 'hackathon-small', '--chain-id', 'chain-123456', '--output', str(target), read=spy)
                self.assertEqual(code, 2, target)
                self.assertEqual(out, '')
            self.assertEqual(existing.read_text(), 'keep')
        self.assertEqual(calls, [])

    def test_private_inside_the_repository_is_allowed_because_it_is_not_tracked(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / 'private').mkdir()
            with mock.patch.object(rc, 'KIT', root), mock.patch.object(rc, 'PRIVATE', root / 'private'):
                self.assertEqual(rc.checked_output(root / 'private' / 'c.txt'), root / 'private' / 'c.txt')
                with self.assertRaises(rc.Refused):
                    rc.checked_output(root / 'notes.txt')

    def test_a_read_failure_names_only_the_error_class_never_a_value(self):
        def boom(*a, **k):
            raise ValueError('contains ' + PASSWORD)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'cred.txt')
            code, out, err = self.run_main('--environment', 'hackathon-small', '--chain-id', 'chain-123456', '--output', str(path), read=boom)
            self.assertEqual(code, 2)
            self.assertIn('ValueError', err)
            self.assertNotIn(PASSWORD, out + err)
            self.assertFalse(path.exists())

    def test_the_journeys_own_reader_supplies_the_external_keycloak_password_not_the_observation_one(self):
        import small_vpn_journey as journey
        sys.path.insert(0, str(KIT / 'tests'))
        from test_small_vpn_journey import CurrentOwner, Secrets, State, Store
        def real(environment, chain_id, config=None):
            return journey.read_chain_credentials(environment, chain_id, config=config, store_factory=lambda *_: Store(), state_factory=State, secret_factory=Secrets, owner_factory=CurrentOwner)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'cred.txt')
            code, out, err = self.run_main('--environment', 'hackathon-small', '--chain-id', 'chain-123456789', '--output', str(path), read=real)
            self.assertEqual(code, 0, err)
            self.assertIn('password=' + 'p' * 40, path.read_text())
            self.assertNotIn('o' * 40, path.read_text())
            self.assertNotIn('p' * 40, out + err)

if __name__ == '__main__':
    unittest.main()
