"""The check helper that downloads the locked charts.

REAL: the lock's chart entries and the digest verification. SIMULATED: the download."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import fetch_locked_charts as tool

BODY = b'chart bytes'
DIGEST = hashlib.sha256(BODY).hexdigest()


class Charts(unittest.TestCase):
    def test_every_chart_entry_of_the_lock_is_a_public_https_package_with_a_digest(self):
        charts = tool.locked_charts(json.loads((KIT / 'upstream-lock.json').read_bytes()))
        self.assertGreater(len(charts), 50)
        self.assertTrue(any('csi-driver-nfs' in url for url, _ in charts.values()), 'a foundation package the storage tests read')
        for name, (url, digest) in charts.items():
            self.assertTrue(url.startswith('https://') and len(digest) == 64 and Path(name).name == name, name)

    def test_only_a_file_with_the_pinned_digest_is_kept_and_a_present_one_is_not_fetched_again(self):
        asked = []

        def opener(request, timeout):
            asked.append(request.full_url)
            response = io.BytesIO(BODY if 'good' in request.full_url else b'other')
            response.__enter__ = lambda: response
            return response
        charts = {'good.tgz': ('https://x/good.tgz', DIGEST), 'bad.tgz': ('https://x/bad.tgz', DIGEST)}
        with tempfile.TemporaryDirectory() as tmp:
            present, downloaded, failed = tool.fetch(charts, tmp, opener=opener, attempts=2, sleep=lambda s: None)
            self.assertEqual((present, downloaded, len(failed)), (0, 1, 1))
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), ['good.tgz'])
            self.assertEqual(tool.fetch(charts, tmp, opener=opener, attempts=1)[:2], (1, 0))
        self.assertEqual(asked.count('https://x/good.tgz'), 1)

    def test_every_lock_is_readable_and_the_carried_packages_are_copied_only_under_their_own_digest(self):
        for lock in tool.LOCKS:
            self.assertTrue(tool.locked_charts(json.loads((KIT / lock).read_bytes())), lock)
        with tempfile.TemporaryDirectory() as tmp:
            source, output = Path(tmp) / 'carried', Path(tmp) / 'cache'
            source.mkdir()
            (source / (DIGEST + '.tgz')).write_bytes(BODY)
            (source / ('0' * 64 + '.tgz')).write_bytes(BODY)
            copied, failed = tool.copy_carried(source, output)
            self.assertEqual((copied, len(failed)), (1, 1))
            self.assertEqual([p.name for p in output.iterdir()], [DIGEST + '.tgz'])

    def test_a_name_that_leaves_the_folder_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
            tool.fetch({'../x.tgz': ('https://x/y.tgz', DIGEST)}, tmp)


if __name__ == '__main__':
    unittest.main()
