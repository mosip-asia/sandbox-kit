import unittest
from pathlib import Path
import re


KIT = Path(__file__).resolve().parents[1]
WORKFLOW = KIT / '.github/workflows/sandbox-kit-orchestrator.yml'


def normalize(text):
    # These assertions cover the legacy lifecycle graph. The profile selector
    # and its fail-closed guard have separate graph and mapping tests.
    import sys
    sys.path.insert(0, str(KIT / 'scripts/operations'))
    from dev_workflow_build import without_profile_resolution
    return without_profile_resolution(text).replace(', resolve_profile]', ']')


class OrchestratorWorkflowGraphTests(unittest.TestCase):
    def setUp(self):
        self.workflow = normalize(WORKFLOW.read_text(encoding='utf-8'))

    def test_public_entry_is_isolated_from_deploy_teardown_and_gates_later_removal(self):
        def job(name):
            return re.search(r'(?ms)^  ' + name + r':\n.*?(?=^  [a-z_]+:\n|\Z)', self.workflow).group(0)
        self.assertIn('needs.keep_deployment.result == \'success\'', job('public_entry_publish'))
        for name in ('teardown_review', 'teardown_plan', 'teardown_apply'):
            self.assertNotIn('public_entry_publish', job(name))
        self.assertIn('needs.end_public_entry_remove.result == \'success\'', job('end_teardown_review'))
        self.assertIn('needs.op_public_entry_remove.result == \'success\'', job('op_review'))
        self.assertIn('needs.op_verify.result == \'success\'', job('op_public_entry_publish'))
        self.assertIn('needs.public_entry_public_probe.result == \'failure\'', job('public_entry_probe_cleanup'))
        self.assertIn('needs.op_public_entry_public_probe.result == \'failure\'', job('op_public_entry_probe_cleanup'))
        for name in ('public_entry_public_probe', 'op_public_entry_public_probe'):
            self.assertNotIn('wg-quick up', job(name))

    def test_start_is_one_reusable_chain_and_orders_platform_before_mosip(self):
        self.assertIn("if: inputs.operation == 'start'", self.workflow)
        self.assertIn('id: authorize', self.workflow)
        self.assertIn('uses: ./.github/workflows/sandbox-kit-unattended-chain.yml', self.workflow)
        self.assertNotIn('full_cycle_orchestrator.sh', self.workflow)
        ordered = ['  capacity_review:', '  capacity_plan:', '  capacity_apply:',
                   '  hosts_review:', '  hosts_deploy:', '  hosts_inspect:',
                   '  platform_review:', '  platform_plan:', '  platform_apply:',
                   '  mosip_review:', '  mosip_plan:', '  mosip_apply:', '  verify:',
                   '  teardown_review:', '  teardown_plan:', '  teardown_apply:',
                   '  inventory:', '  abandon:']
        positions = [self.workflow.index(job) for job in ordered]
        self.assertEqual(positions, sorted(positions))
        mosip_review = self.workflow.index('  mosip_review:')
        self.assertIn('platform_apply', self.workflow[mosip_review:self.workflow.index('  mosip_plan:')])
        self.assertIn("needs.inventory.result == 'success' && (needs.teardown_apply.result == 'success'", self.workflow)

    def test_pause_and_resume_are_digest_handed_off_after_verify_before_teardown(self):
        ordered = ['  verify:', '  pause_review:', '  pause_plan:', '  pause_apply:',
                   '  resume_review:', '  resume_plan:', '  resume_apply:', '  teardown_review:']
        positions = [self.workflow.index(job) for job in ordered]
        self.assertEqual(positions, sorted(positions))
        self.assertIn('mode: pause', self.workflow)
        self.assertIn('mode: resume', self.workflow)
        self.assertIn('needs: [start, pause_apply]', self.workflow)
        for name in ('pause_review', 'resume_review'):
            self.assertIn('sandbox-kit-chain-capacity-lifecycle-review.yml',
                          self.workflow[self.workflow.index('  ' + name + ':'):])

    def test_interrupted_chain_teardown_is_read_only_until_same_chain_verify_and_teardown(self):
        self.assertIn("if: inputs.operation == 'teardown-interrupted-chain'", self.workflow)
        self.assertIn('orchestrator_resume_checkpoint.py', self.workflow)
        self.assertIn('uses: ./.github/workflows/sandbox-kit-chain-cluster-verify.yml', self.workflow)
        self.assertIn('uses: ./.github/workflows/sandbox-kit-chain-abandon.yml', self.workflow)
        resume_at = self.workflow.index('  resume_checkpoint:')
        resume = self.workflow[resume_at:]
        self.assertNotIn('mode: deploy', resume)
        self.assertNotIn('mode: inspect', resume)

    def test_reusable_vpn_stage_calls_inherit_the_wireguard_secret(self):
        jobs = ['hosts_deploy', 'hosts_inspect', 'platform_review', 'platform_plan',
                'platform_apply', 'mosip_review', 'mosip_plan', 'mosip_apply', 'verify',
                'resume_verify']
        for job in jobs:
            match = re.search(r'(?ms)^  ' + re.escape(job) + r':\n.*?(?=^  [a-z_]+:\n|\Z)', self.workflow)
            self.assertIsNotNone(match, job)
            self.assertIn('secrets: inherit', match.group(0), job)

    def test_reusable_calls_supply_every_required_input_and_secret(self):
        errors = []
        jobs = re.finditer(r'(?ms)^  ([a-zA-Z0-9_-]+):\n(.*?)(?=^  [a-zA-Z0-9_-]+:\n|\Z)', self.workflow)
        for job in jobs:
            body = job.group(2)
            target = re.search(r'^    uses: \./\.github\/workflows\/([^\n]+)$', body, re.M)
            if not target:
                continue
            path = KIT / '.github/workflows' / target.group(1)
            called = path.read_text(encoding='utf-8')
            call_section = called.split('  workflow_call:\n', 1)[1].split('  workflow_dispatch:', 1)[0]
            dispatch_section = ''
            if '  workflow_dispatch:\n' in called:
                dispatch_section = called.split('  workflow_dispatch:\n', 1)[1].split('\njobs:', 1)[0]
            with_match = re.search(r'(?ms)^    with:\n(.*?)(?=^    [a-zA-Z_][a-zA-Z0-9_-]*:|\Z)', body)
            provided = set(re.findall(r'^      ([a-zA-Z0-9_-]+):', with_match.group(1), re.M)) if with_match else set()
            call_sections = [('workflow_call', call_section)]
            if dispatch_section:
                call_sections.append(('workflow_dispatch', dispatch_section))
            for label, section in call_sections:
                inputs = re.findall(r'^      ([a-zA-Z0-9_-]+):\n        required: true$', section, re.M)
                for missing in sorted(set(inputs) - provided):
                    errors.append('%s misses %s input %s' % (job.group(1), label, missing))
            required_secrets = set(re.findall(r'^      ([A-Z][A-Z0-9_]*):\n        required: true$', call_section, re.M))
            required_secrets.update(re.findall(r'\$\{\{\s*secrets\.([A-Z][A-Z0-9_]*)', called))
            secrets_match = re.search(r'(?ms)^    secrets:\n(.*?)(?=^    [a-zA-Z_][a-zA-Z0-9_-]*:|\Z)', body)
            inherited = re.search(r'^    secrets: inherit$', body, re.M) is not None
            secret_block = secrets_match.group(1) if secrets_match else ''
            if required_secrets and not inherited:
                mapped = set(re.findall(r'^      ([A-Z][A-Z0-9_]*):', secret_block, re.M))
                for missing in sorted(set(required_secrets) - mapped):
                    errors.append('%s misses required secret %s' % (job.group(1), missing))
        self.assertEqual(errors, [])


if __name__ == '__main__':
    unittest.main()
