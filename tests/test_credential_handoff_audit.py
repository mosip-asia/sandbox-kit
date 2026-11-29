"""Offline audit that browser-started chains take credentials and runtime inputs only from the generation store.

Static: it reads the reviewed runners and the workflows the orchestrator calls. It proves nothing about live behaviour;
the live proof is the acceptance chains. The foundation workflow is the older manual rehearsal path and is out of scope.
"""
from pathlib import Path
import re
import unittest

KIT = Path(__file__).resolve().parents[1]
OPS = KIT / 'scripts/operations'
WORKFLOWS = KIT / '.github/workflows'
RUNNERS = ('capacity_review_runner.py', 'hosts_review_runner.py', 'platform_review_runner.py', 'mosip_review_runner.py')
LOCAL_INPUT = re.compile(r"--machines-tfvars|\bprivate/|KIT_PRIVATE|Path\.home\(|expanduser|~/\.|/Users/")


def called(name):
    text = (WORKFLOWS / name).read_text()
    return [m.group(1) for m in re.finditer(r'uses: \./\.github/workflows/([\w.-]+)', text)]


def browser_flow():
    seen, queue = set(), ['sandbox-kit-orchestrator.yml']
    while queue:
        name = queue.pop()
        if name not in seen:
            seen.add(name)
            queue.extend(called(name))
    return sorted(seen)


class HandoffAuditTests(unittest.TestCase):
    def test_every_stage_review_runner_reads_credentials_from_its_own_generation(self):
        for name in RUNNERS:
            source = (OPS / name).read_text()
            with self.subTest(runner=name):
                self.assertIn('ChainSecretStore', source)
                self.assertRegex(source, r"gate\['deployment_generation'\]|deployment_generation=generation")
                self.assertNotRegex(source, LOCAL_INPUT)

    def test_no_workflow_in_the_browser_flow_needs_a_locally_prepared_file(self):
        flow = browser_flow()
        self.assertIn('sandbox-kit-chain-cluster-apply.yml', flow)
        self.assertIn('sandbox-kit-chain-small-vpn-journey.yml', flow)
        self.assertNotIn('sandbox-kit-foundation.yml', flow)
        for name in flow:
            with self.subTest(workflow=name):
                self.assertNotRegex((WORKFLOWS / name).read_text(), LOCAL_INPUT)

    def test_the_browser_dispatch_takes_only_an_environment_and_an_operation(self):
        text = (WORKFLOWS / 'sandbox-kit-orchestrator.yml').read_text()
        inputs = text[text.index('workflow_dispatch:'):text.index('\njobs:')]
        names = re.findall(r'^      ([a-z_]+):\n        description', inputs, re.M)
        # `diagnostic` is a fixed choice (none or network), so it cannot carry a path, a credential or any other value.
        self.assertTrue(set(names) <= {'operation', 'environment', 'lifecycle_scope', 'chain_id', 'esignet', 'esignet_enabled', 'diagnostic', 'confirm'}, names)
        diagnostic = inputs[inputs.index('      diagnostic:'):]
        self.assertIn('type: choice', diagnostic.split('\npermissions:')[0])
        self.assertEqual(re.findall(r'^          - (\w+)$', diagnostic.split('\npermissions:')[0], re.M), ['none', 'network'])
        self.assertFalse([n for n in names if re.search(r'path|file|tfvars|credential|secret|key', n)])


if __name__ == '__main__':
    unittest.main()
