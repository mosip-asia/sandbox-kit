import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = {
    '.github/workflows/sandbox-kit-app-update.yml': ('application', 'wg-quick up'),
    '.github/workflows/sandbox-kit-node-alerts.yml': ('configure', 'wg-quick up'),
    '.github/workflows/sandbox-kit-reference-stages.yml': ('reviewed-stage', 'wg-quick up'),
    '.github/workflows/sandbox-kit-chain-hosts-apply.yml': ('bootstrap', 'wg-quick up'),
    '.github/workflows/sandbox-kit-chain-cluster-review.yml': ('review', 'wg-quick up'),
    '.github/workflows/sandbox-kit-chain-net-diagnostic.yml': ('diagnose', 'wg-quick up'),
    '.github/workflows/sandbox-kit-chain-cluster-apply.yml': ('apply', 'wg-quick up'),
    '.github/workflows/sandbox-kit-chain-cluster-verify.yml': ('verify', 'wg-quick up'),
    '.github/workflows/sandbox-kit-chain-private-probe.yml': ('probe', 'wg-quick up'),
    '.github/workflows/sandbox-kit-chain-cluster-plan.yml': ('plan', 'wg-quick up'),
}


class WireGuardConcurrencyTests(unittest.TestCase):
    def test_all_shipped_runner_vpn_workflows_are_covered(self):
        paths = {str(path.relative_to(ROOT)) for path in (ROOT / '.github/workflows').glob('*.yml')
                 if 'wg-quick up' in path.read_text() or 'wireguard.sh up' in path.read_text()}
        self.assertEqual(paths, set(WORKFLOWS))

    def test_vpn_workflows_share_one_repository_wide_job_lock(self):
        for path, (job_name, network_command) in WORKFLOWS.items():
            with self.subTest(path=path):
                text = (ROOT / path).read_text()
                match = re.search(r'^  ' + re.escape(job_name) + r':\n(.*?)(?=^  [A-Za-z0-9_-]+:|\Z)',
                                  text, re.MULTILINE | re.DOTALL)
                self.assertIsNotNone(match)
                job = match.group(1)
                self.assertIn(network_command, job)
                job_lock = re.search(r'(?m)^    concurrency:\n      group: sandbox-kit-wireguard-\$\{\{ github\.repository \}\}\n      cancel-in-progress: false(?:\n      queue: max)?$', job)
                workflow_lock = re.search(r'(?m)^concurrency:\n  group: sandbox-kit-wireguard-\$\{\{ github\.repository \}\}\n  cancel-in-progress: false$', text)
                self.assertTrue(job_lock or workflow_lock, path)


if __name__ == '__main__':
    unittest.main()
