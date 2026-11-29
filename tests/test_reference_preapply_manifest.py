"""Pre-apply manifest stays values-free and enforces protected inputs."""
import json
import subprocess
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from build_reference_preapply_manifest import REQUIRED, build_manifest, topology


class ReferencePreapplyManifest(unittest.TestCase):
    def setUp(self):
        if self._testMethodName == 'test_topology_derives_exact_reviewed_peak':
            return
        result = subprocess.run(['git', '-C', str(KIT), 'rev-parse', '--verify', 'HEAD'],
                                capture_output=True)
        if result.returncode:
            self.skipTest('the checkout has no committed HEAD')

    def test_topology_derives_exact_reviewed_peak(self):
        value = topology()
        self.assertEqual(value['workload'], {'vms': 11, 'vcpus': 82, 'data_disks': 4, 'root_and_data_ebs_gib': 1186})
        self.assertEqual(value['peak'], {'vms': 12, 'vcpus': 84, 'disks': 16, 'ebs_gib': 1250})

    def test_manifest_reports_missing_inputs_without_claiming_a_live_plan(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = build_manifest(root)
        self.assertEqual(manifest['protected_input_count'], len(REQUIRED))
        self.assertEqual(manifest['protected_input_ready_count'], 0)
        self.assertFalse(manifest['actual_plan']['created'])
        self.assertFalse(manifest['actual_plan']['mock_provider_plan_is_live_plan'])
        self.assertFalse(manifest['apply_authorized'])
        owners = {row['owner']: row for row in manifest['terraform_owners']}
        self.assertIn('one VPC, one internet gateway, two public and two private subnets', owners['shared-base']['resources'])
        self.assertIn('11 workload EC2 instances and 15 encrypted root/data EBS volumes', owners['reference-machines']['resources'])
        self.assertTrue(any('optional NAT gateway' in item for item in owners['shared-base']['resources']))

    def test_only_protected_regular_inputs_receive_hashes_and_no_values_escape(self):
        fixture_value = 'protected-fixture-secret-value'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for relative in REQUIRED.values():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.parent.chmod(0o700)
                path.write_text(fixture_value)
                path.chmod(0o600)
            (root / 'credentials').chmod(0o700)
            manifest = build_manifest(root)
            serialized = json.dumps(manifest)
        self.assertEqual(manifest['protected_input_ready_count'], len(REQUIRED))
        self.assertNotIn(fixture_value, serialized)
        self.assertTrue(all(len(row['sha256']) == 64 for row in manifest['required_protected_inputs']))

    def test_group_or_other_readable_input_is_not_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / REQUIRED['execution_review']
            path.write_text('fixture')
            path.chmod(0o644)
            self.assertEqual(build_manifest(root)['protected_input_ready_count'], 0)

    def test_group_readable_or_symlinked_parent_is_not_accepted(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as outside:
            root = Path(directory)
            credentials = root / 'credentials'
            credentials.mkdir(mode=0o700)
            for name in ('main.json', 'observation.json', 'external.json', 'prerequisites.json'):
                (credentials / name).write_text('fixture')
                (credentials / name).chmod(0o600)
            credentials.chmod(0o755)
            self.assertEqual(build_manifest(root)['protected_input_ready_count'], 0)
            credentials.chmod(0o700)
            (root / 'tls').symlink_to(outside)
            for name in ('main.crt', 'main.key', 'observ.crt', 'observ.key'):
                path = Path(outside) / name
                path.write_text('fixture')
                path.chmod(0o600)
            rows = build_manifest(root)['required_protected_inputs']
            self.assertTrue(all(row['status'] != 'present_protected' for row in rows if row['name'].endswith('certificate') or row['name'].endswith('private_key')))


if __name__ == '__main__': unittest.main()
