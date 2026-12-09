"""A failed standalone verify must keep its failure diagnostics.

The incident (hackathon-small, 9 Dec 2026): the first verification had retained `mosip/verify/1/output-evidence.json`; a repeat verify reuses attempt 1, its failure diagnostics were written
to the same key, every retained object is create-only, and the whole bundle was lost. Failure diagnostics of a verification now have their own action and this run's own part of the key.

REAL: chain_stage_interface.evidence_prefix and run_label, chain_stage_output.retain and read, cluster_phase_diagnostics.retain_diagnostics.
SIMULATED: the protected store (a create-only dictionary, as in test_chain_stage_output).
"""
import datetime
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'tests'))

import chain_stage_interface as csi
import chain_stage_output as output
import cluster_phase_diagnostics as cpd
from test_chain_stage_output import Store

ENV, CHAIN = 'hackathon-small', 'chain-1'
WORKFLOWS = KIT / '.github/workflows'


class RunLabel(unittest.TestCase):
    def test_a_run_in_actions_is_named_by_its_id_and_attempt_so_a_rerun_of_failed_jobs_does_not_collide(self):
        self.assertEqual(csi.run_label({'GITHUB_RUN_ID': '48281686680', 'GITHUB_RUN_ATTEMPT': '2'}), '48281686680-2')

    def test_outside_actions_it_is_a_utc_time(self):
        now = datetime.datetime(2026, 12, 9, 11, 9, 5, tzinfo=datetime.timezone.utc)
        self.assertEqual(csi.run_label({}, now), 'local-20261209T110905Z')
        self.assertEqual(csi.run_label({'GITHUB_RUN_ID': 'x', 'GITHUB_RUN_ATTEMPT': '1'}, now), 'local-20261209T110905Z')

    def test_the_prefix_takes_only_a_label_of_that_shape(self):
        base = 'environments/%s/chains/%s/mosip/verify-diagnostics/1/' % (ENV, CHAIN)
        self.assertEqual(csi.evidence_prefix(ENV, CHAIN, 'mosip', 'verify-diagnostics', 1, '48281686680-1'), base + '48281686680-1/')
        for bad in ('', '../x', '1-1/../2', 'abc', '1', '1-', 123):
            with self.assertRaises(ValueError, msg=repr(bad)):
                csi.evidence_prefix(ENV, CHAIN, 'mosip', 'verify-diagnostics', 1, bad)

    def test_without_a_label_every_existing_prefix_is_unchanged(self):
        self.assertEqual(csi.evidence_prefix(ENV, CHAIN, 'mosip', 'verify', 1), 'environments/%s/chains/%s/mosip/verify/1/' % (ENV, CHAIN))
        self.assertEqual(csi.evidence_prefix(ENV, CHAIN, 'vpn-journey', 'net-diagnostics', 1), 'environments/%s/chains/%s/vpn-journey/net-diagnostics/1/' % (ENV, CHAIN))


class TheCollision(unittest.TestCase):
    def first_verification(self, store):
        """What the first successful verification leaves: its evidence under mosip/verify/1."""
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'verification.json').write_bytes(b'{"first_verification": true}')
            output.retain(ENV, CHAIN, 'mosip', 'verify', 1, directory, ['verification.json'], store=store)

    def failed_repeat(self, store, run):
        return cpd.retain_diagnostics(ENV, CHAIN, 'mosip', 1, {'init.log': b'init', 'network.log': b'net', 'findings.json': b'{}'}, store=store, action='verify-diagnostics', run=run)

    def test_the_old_key_refuses_the_failure_diagnostics_which_is_how_they_were_lost(self):
        store = Store()
        self.first_verification(store)
        with self.assertRaises(output.OutputFailure):
            cpd.retain_diagnostics(ENV, CHAIN, 'mosip', 1, {'init.log': b'init', 'findings.json': b'{}'}, store=store, action='verify')

    def test_two_failed_repeats_after_a_first_verification_each_keep_everything(self):
        store = Store()
        self.first_verification(store)
        first = self.failed_repeat(store, '100-1')
        second = self.failed_repeat(store, '101-1')
        third = self.failed_repeat(store, '101-2')                                   # a re-run of the failed jobs of run 101
        self.assertEqual(len({first['evidence_prefix'], second['evidence_prefix'], third['evidence_prefix']}), 3)
        for result in (first, second, third):
            self.assertTrue(result['evidence_prefix'].startswith('environments/%s/chains/%s/mosip/verify-diagnostics/1/' % (ENV, CHAIN)))
            for name in ('init.log', 'network.log', 'findings.json', 'output-evidence.json'):
                self.assertIn(result['evidence_prefix'] + name, store.client.objects)
        # the first verification's own evidence is untouched
        self.assertEqual(output.read(ENV, CHAIN, 'mosip', 'verify', 1, 'verification.json', store=store), b'{"first_verification": true}')

    def test_the_same_run_cannot_overwrite_its_own_evidence(self):
        store = Store()
        self.failed_repeat(store, '100-1')
        with self.assertRaises(output.OutputFailure):
            self.failed_repeat(store, '100-1')

    def test_what_is_retained_reads_back_verified_under_the_same_label(self):
        store = Store()
        self.failed_repeat(store, '100-1')
        self.assertEqual(output.read(ENV, CHAIN, 'mosip', 'verify-diagnostics', 1, 'network.log', store=store, run='100-1'), b'net')

    def test_it_does_not_touch_the_apply_diagnostics_the_recovery_reads(self):
        """mosip_recovery reads `mosip/diagnostics/<attempt>/stage.log` and lists that prefix; the new key is a different action, so neither sees it."""
        store = Store()
        self.failed_repeat(store, '100-1')
        diagnostics = csi.evidence_prefix(ENV, CHAIN, 'mosip', 'diagnostics', 1)
        self.assertFalse([key for key in store.client.objects if key.startswith(diagnostics)])


class Wiring(unittest.TestCase):
    def test_the_verify_failure_step_uses_the_verify_action_which_the_script_retains_under_the_new_key(self):
        text = (WORKFLOWS / 'sandbox-kit-chain-cluster-verify.yml').read_text()
        self.assertIn('--stage mosip --action verify --attempt "$ATTEMPT" --work "$RUNNER_TEMP/reference-logs"', text)
        self.assertIn('mosip/verify-diagnostics/<attempt>/<run id>-<run attempt>/', text)
        source = (KIT / 'scripts/operations/cluster_phase_diagnostics.py').read_text()
        self.assertIn("action='verify-diagnostics', run=chain_stage_interface.run_label()", source)

    def test_a_failed_standalone_verify_takes_the_routing_diagnostic_the_deploy_chain_takes_under_its_own_run_key(self):
        orchestrator = (WORKFLOWS / 'sandbox-kit-orchestrator.yml').read_text()
        job = orchestrator.split('\n  op_routing_diag:\n', 1)[1].split('\n  op_public_entry_publish:\n', 1)[0]
        self.assertIn("needs.op_verify.result == 'failure'", job)
        self.assertIn('!cancelled()', job)
        self.assertIn('sandbox-kit-chain-net-diagnostic.yml', job)
        self.assertIn('checkpoint: routing', job)
        self.assertIn("per_run_evidence: 'true'", job)
        self.assertIn('needs.op_check.outputs.hosts_attempt', job)
        self.assertIn('needs.op_check.outputs.capacity_attempt', job)
        deploy = orchestrator.split('\n  routing_diag:\n', 1)[1].split('\n  keep_deployment:\n', 1)[0]
        self.assertNotIn('per_run_evidence', deploy)                                   # the deploy chain keeps its own path (chain_evidence reads net-diagnostics/1)
        diagnostic = (WORKFLOWS / 'sandbox-kit-chain-net-diagnostic.yml').read_text()
        self.assertIn('KIT_EVIDENCE_PER_RUN: ${{ inputs.per_run_evidence }}', diagnostic)

    def test_the_routing_diagnostic_adds_the_run_part_only_when_asked(self):
        source = (KIT / 'scripts/operations/net_diagnostic.py').read_text()
        self.assertIn("os.environ.get('KIT_EVIDENCE_PER_RUN') == 'true'", source)
        self.assertIn("extra = {'run': chain_stage_interface.run_label()} if per_run else {}", source)


if __name__ == '__main__':
    unittest.main()
