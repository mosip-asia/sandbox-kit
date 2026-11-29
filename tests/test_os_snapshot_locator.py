"""The dated Ubuntu snapshot is accepted only as a pinned pool path; other hosts stay rejected."""
import json
import re
import sys
import unittest
from pathlib import Path
from urllib.parse import urlparse

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from collect_os_packages import reviewed_locator

POOL = 'https://snapshot.ubuntu.com/ubuntu/20261004T104631Z/pool/main/a/apt/apt_2.8.3_amd64.deb'


class SnapshotLocator(unittest.TestCase):
    def test_pinned_pool_path_and_live_hosts_are_accepted(self):
        for url in (POOL, 'https://archive.ubuntu.com/ubuntu/pool/main/a.deb', 'https://security.ubuntu.com/ubuntu/pool/main/a.deb',
                    'https://apt.postgresql.org/pub/repos/apt/pool/main/p/postgresql.deb'):
            with self.subTest(url=url):
                self.assertTrue(reviewed_locator(urlparse(url)))

    def test_other_snapshot_paths_and_hosts_are_rejected(self):
        for url in ('https://snapshot.ubuntu.com/ubuntu/20261004T104631Z/dists/noble/InRelease',
                    'https://snapshot.ubuntu.com/ubuntu/latest/pool/main/a.deb',
                    'https://snapshot.ubuntu.com/ubuntu/20261004/pool/main/a.deb',
                    'https://snapshot.ubuntu.com/ubuntu/20261004T104631Z/pool/../x',
                    'https://snapshot.example/ubuntu/20261004T104631Z/pool/main/a.deb'):
            with self.subTest(url=url):
                self.assertFalse(reviewed_locator(urlparse(url)))

    def test_the_inputs_name_a_well_formed_snapshot(self):
        inputs = json.loads((KIT / 'terraform/os-package-inputs.json').read_text())
        self.assertRegex(inputs['ubuntu_snapshot'], r'^[0-9]{8}T[0-9]{6}Z$')


if __name__ == '__main__':
    unittest.main()
