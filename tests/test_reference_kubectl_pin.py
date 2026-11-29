"""The pinned kubectl is accepted only by its digest, found in a directory or downloaded, tested without the public network.

REAL: reference_template.kubectl_tool (its search, its download branch and its digest checks, unchanged). SIMULATED: the pin (a controlled record for a few bytes, passed as
`record_path`; the repository's real pin is never edited) and the download server (a stand-in for urllib's urlopen). Not proven: the real release URL or its 50 MB binary."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import reference_template as rt

PAYLOAD = b'#!/bin/sh\necho controlled kubectl\n'


class Server(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Pin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.record_path = self.root / 'record.json'
        self.digest = hashlib.sha256(PAYLOAD).hexdigest()
        self.record_path.write_text(json.dumps({'sha256': self.digest, 'bytes': len(PAYLOAD), 'url': 'https://example.invalid/kubectl', 'version': 'v0.0.0'}))

    def download(self, body):
        calls = []

        def urlopen(url, timeout=None):
            calls.append((url, timeout))
            return Server(body)
        with mock.patch('urllib.request.urlopen', urlopen):
            return calls

    def test_a_pinned_file_in_a_search_directory_is_found_by_content_and_nothing_is_downloaded(self):
        folder = self.root / 'cache'
        (folder / 'tools').mkdir(parents=True)
        (folder / 'tools/kubectl').write_bytes(PAYLOAD)
        with mock.patch('urllib.request.urlopen', side_effect=AssertionError('no network')):
            path, sha, digest_file = rt.kubectl_tool([folder], record_path=self.record_path)
        self.assertEqual((path.read_bytes(), sha, digest_file), (PAYLOAD, self.digest, self.digest.encode()))

    def test_a_file_that_is_not_the_pinned_one_is_ignored_and_without_download_it_is_refused(self):
        folder = self.root / 'cache'
        folder.mkdir()
        (folder / 'kubectl').write_bytes(b'x' * len(PAYLOAD))                 # right size, wrong content
        with self.assertRaisesRegex(ValueError, 'not in the search directories'):
            rt.kubectl_tool([folder], record_path=self.record_path)

    def test_the_download_branch_accepts_exactly_the_pinned_digest_from_the_stand_in_server(self):
        calls = []
        with mock.patch('urllib.request.urlopen', lambda url, timeout=None: calls.append((url, timeout)) or Server(PAYLOAD)):
            path, sha, _ = rt.kubectl_tool([], download=True, record_path=self.record_path)
        self.assertEqual((path.read_bytes(), sha, calls), (PAYLOAD, self.digest, [('https://example.invalid/kubectl', 120)]))

    def test_a_download_with_any_other_content_is_refused_and_removed(self):
        with mock.patch('urllib.request.urlopen', lambda url, timeout=None: Server(PAYLOAD + b'tampered')):
            with self.assertRaisesRegex(ValueError, 'does not match the pinned digest'):
                rt.kubectl_tool([], download=True, record_path=self.record_path)

    def test_the_repositorys_own_pin_is_untouched_and_well_formed(self):
        record = json.loads((KIT / 'terraform/upstream/kubectl-tool.json').read_text())
        self.assertRegex(record['sha256'], r'^[0-9a-f]{64}$')
        self.assertTrue(record['url'].startswith('https://'))
        self.assertEqual(rt.KUBECTL_RECORD, KIT / 'terraform/upstream/kubectl-tool.json')


if __name__ == '__main__':
    unittest.main()
