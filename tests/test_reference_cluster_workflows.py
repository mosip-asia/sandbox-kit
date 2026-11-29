"""Static checks of the cluster workflows' reference-profile branches (they cannot run here; they are parsed and read)."""
from pathlib import Path
import re
import shutil
import subprocess
import unittest

KIT = Path(__file__).resolve().parents[1]
W = KIT / '.github/workflows'
REVIEW = (W / 'sandbox-kit-chain-cluster-review.yml').read_text()
PLAN = (W / 'sandbox-kit-chain-cluster-plan.yml').read_text()
APPLY = (W / 'sandbox-kit-chain-cluster-apply.yml').read_text()
HOSTS = (W / 'sandbox-kit-chain-hosts-apply.yml').read_text()
ALL = {'review': REVIEW, 'plan': PLAN, 'apply': APPLY, 'hosts': HOSTS}


def run_blocks(text):
    """Every `run: |` block with its YAML indentation removed, for a bash syntax check."""
    blocks = []
    lines = text.split('\n')
    for index, line in enumerate(lines):
        match = re.match(r'^(\s*)run: \|\s*$', line)
        if not match:
            continue
        indent = len(match.group(1)) + 2
        body = []
        for follow in lines[index + 1:]:
            if follow.strip() and len(follow) - len(follow.lstrip()) < indent:
                break
            body.append(follow[indent:] if follow.strip() else '')
        blocks.append('\n'.join(body))
    return blocks


class ReferenceClusterWorkflowTests(unittest.TestCase):
    def test_every_edited_workflow_parses_and_every_shell_block_is_valid_bash(self):
        if shutil.which('ruby'):
            for name, text in ALL.items():
                path = W / {'review': 'sandbox-kit-chain-cluster-review.yml', 'plan': 'sandbox-kit-chain-cluster-plan.yml',
                            'apply': 'sandbox-kit-chain-cluster-apply.yml', 'hosts': 'sandbox-kit-chain-hosts-apply.yml'}[name]
                result = subprocess.run(['ruby', '-ryaml', '-e', 'YAML.load_file(ARGV[0])', str(path)], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, name + ': ' + result.stderr[-200:])
        for name, text in ALL.items():
            for block in run_blocks(text):
                # GitHub expressions are substituted before bash runs; a placeholder keeps the syntax check honest.
                result = subprocess.run(['bash', '-n'], input=re.sub(r'\$\{\{.*?\}\}', 'X', block), capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, name + ': ' + result.stderr[-200:] + block[:200])

    def test_all_four_reference_stages_are_accepted_by_review_plan_and_apply(self):
        for name, text in (('review', REVIEW), ('plan', PLAN), ('apply', APPLY)):
            self.assertIn('^(observation|rancher|platform|mosip)$', text, name)
        for name, text in (('review', REVIEW), ('plan', PLAN)):
            self.assertIn('workflow_call:', text, name)
            self.assertNotIn('workflow_dispatch:', text, name)

    def test_observation_uses_the_platform_layer_and_rancher_has_no_terraform_layer(self):
        for name, text in (('plan', PLAN), ('apply', APPLY)):
            self.assertIn('observation) LAYER=platform', text, name)
        self.assertIn("if: inputs.stage != 'rancher'", PLAN)          # no backend and no Terraform plan
        self.assertIn("if: inputs.stage == 'rancher'", PLAN)          # the explicit empty plan instead
        self.assertIn('rancher_plan_record.py', PLAN)
        self.assertIn('if [[ "$STAGE" != rancher ]]; then', APPLY)    # no backend and no Terraform init

    def test_the_gate_and_the_guarded_deploy_still_run_for_every_stage(self):
        self.assertIn('chain_apply.py', APPLY)
        self.assertIn('with_guard.py', APPLY)
        # Only the apply step uses the gate's approved digest; the read-only inspection has its own (next test).
        self.assertEqual(APPLY.count("--review-sha256 \"${{ steps.prepare.outputs.approved_review_sha256 }}\""), 1)
        self.assertIn('chain_gate.py --environment "$ENVIRONMENT" --chain-id "$CHAIN_ID" --stage "$STAGE" --action plan', PLAN)
        # Nothing in the new branches skips or relaxes the claim: the prepare step has no stage condition.
        prepare = APPLY[APPLY.index('id: prepare') - 200:APPLY.index('id: prepare')]
        self.assertNotIn('if:', prepare)

    def test_the_reference_handoffs_are_retained_and_fail_closed(self):
        self.assertIn('rancher-handoff.json', APPLY)
        self.assertIn('platform-first-initialization.json', APPLY)
        self.assertIn('hosts/observ.kubeconfig', HOSTS)
        self.assertIn('--file hosts/main.kubeconfig --file hosts/postgres.password --file host-handoff.json', HOSTS)
        # Retention reads each named file, so a missing one stops the job; nothing here swallows that failure.
        retain = APPLY[APPLY.index('Retain the plan-bound cluster inspection'):APPLY.index('Record the attempt as applied')]
        self.assertNotIn('continue-on-error', retain)
        self.assertNotIn('|| true', retain)

    def test_the_review_builds_reference_stages_with_the_runner_and_keeps_the_selection_runners(self):
        self.assertIn('reference_review_runner.py', REVIEW)
        self.assertIn('platform_review_runner.py', REVIEW)
        self.assertIn('mosip_review_runner.py', REVIEW)
        self.assertIn('rancher_attempt', REVIEW)
        self.assertIn('MOSIP_CAPTCHA_SITE_KEY: ${{ secrets.MOSIP_CAPTCHA_SITE_KEY }}', REVIEW)
        # The CAPTCHA secrets are passed to the build step only, never to the plan or apply workflows.
        self.assertNotIn('CAPTCHA', PLAN)
        self.assertNotIn('CAPTCHA', APPLY)

    def test_reference_recovery_is_applied_as_recover_and_read_back_without_the_flag(self):
        self.assertIn('--action "$ACTION"', APPLY)
        self.assertIn("'recover' if any(s.get('mosip_completion_recovery')", APPLY)
        # The inspection after a recovery pass uses the derived read-only review and its own digest.
        self.assertIn('review_without_recovery.py', APPLY)
        self.assertIn('--review "$RUNNER_TEMP/reference-logs/commands/inspect-stage.json"', APPLY)
        self.assertIn('--review-sha256 "$READONLY_SHA"', APPLY)
        # The apply itself still uses the gate's approved review and its digest.
        self.assertIn('--review "$RUNNER_TEMP/reference-logs/commands/approved-stage.json" --review-sha256 "${{ steps.prepare.outputs.approved_review_sha256 }}"', APPLY)
        # Two review paths: the MOSIP pass and, only for a development continuation, the platform completion recovery (the runner refuses it without one).
        self.assertEqual(REVIEW.count('--recover'), 2)
        self.assertIn('"$STAGE" == platform && "${{ inputs.recovery }}" == true', REVIEW)
        self.assertIn('recovery:', REVIEW)
        verify = (KIT / 'scripts/operations/chain_verify.py').read_text()
        self.assertIn('for flag in review_without_recovery.FLAGS:', verify)
        # Verification never gains an apply path: it runs the verify action only.
        self.assertIn("run_stages('verify'", verify)


if __name__ == '__main__':
    unittest.main()
