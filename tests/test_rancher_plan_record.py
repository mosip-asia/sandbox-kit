"""The Rancher stage has no Terraform plan; its reviewed bundle is recorded as an explicit empty plan for the gate."""
import datetime as dt
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_apply
import chain_authorization_dispatch as dispatch
import chain_plan_evidence
import chain_stage_output
import hosts_review_runner
import kit_environments as ke
import rancher_plan_record as rpr
from test_chain_apply import Client, StoreWith
from test_chain_gate import Chain, Claims, Owner

NOW = dt.datetime(2026, 11, 21, 12, 0, tzinfo=dt.timezone.utc)
SHA = 'a' * 40


def review(env, **edit):
    stage = {'approved': False, 'capacity_apply_allowed': False, 'bootstrap': {}, 'bound_files': []}
    stage.update(edit)
    return {'environment': env, 'kit_revision': SHA, 'expires_at': '2026-11-23T00:00:00+00:00', 'stages': {'rancher': stage}}


class RancherPlanRecordTests(unittest.TestCase):
    def setUp(self):
        self.config = ke.load()
        self.env = ke.reference_identity()['id']
        registered = ke.environment(self.env, self.config)
        self.record = dispatch.build_authorization(
            environment=self.env, lifecycle_scope='rehearsal-and-teardown', actor='operator',
            repository=self.config['github']['repository'], ref='refs/heads/' + self.config['github']['branch'],
            commit=SHA, run_id='1', config_bytes=(KIT / 'sandbox-kit.config.json').read_bytes(),
            lock_digests=dispatch._lock_digests(KIT), profile=registered['profile'],
            capabilities=dispatch._capabilities(self.env, self.config), now=NOW)
        self.actions = {'repository': self.config['github']['repository'],
                        'ref': 'refs/heads/' + self.config['github']['branch'], 'sha': SHA,
                        'actor': 'operator', 'triggering_actor': 'operator'}

    def written(self, directory, **edit):
        path = Path(directory) / 'stage.json'
        path.write_text(json.dumps(review(self.env, **edit)))
        return rpr.write(path, Path(directory) / 'out'), Path(directory) / 'out'

    def test_the_evidence_is_an_honest_empty_plan_bound_to_the_exact_review(self):
        with tempfile.TemporaryDirectory() as directory:
            digests, out = self.written(directory)
            document = json.loads((out / 'prepared-plan.json').read_bytes())
            self.assertEqual((document['no_terraform_plan'], document['resource_changes']), (True, []))
            self.assertEqual(document['review_sha256'], hashlib.sha256((Path(directory) / 'stage.json').read_bytes()).hexdigest())
            self.assertTrue((out / 'prepared.tfplan').read_bytes().startswith(rpr.MARKER))
            proposed = json.loads((out / 'proposed-stage.json').read_bytes())['stages']['rancher']
            self.assertEqual(proposed['plan_sha256'], digests['plan_sha256'])
            self.assertIs(proposed['approved'], False)
            self.assertIs(proposed['capacity_apply_allowed'], False)

    def test_a_changed_bundle_changes_the_plan_digest(self):
        with tempfile.TemporaryDirectory() as one, tempfile.TemporaryDirectory() as two:
            a, _ = self.written(one)
            b, _ = self.written(two, bound_files=[{'path': 'x', 'sha256': '0' * 64, 'private': True}])
            self.assertNotEqual(a['plan_sha256'], b['plan_sha256'])

    def test_only_an_unapproved_capacity_free_rancher_only_review_without_plan_fields_is_accepted(self):
        for edit in ({'approved': True}, {'capacity_apply_allowed': True}, {'plan_sha256': 'f' * 64}):
            with self.subTest(edit=edit), tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
                self.written(directory, **edit)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'stage.json'
            both = review(self.env)
            both['stages']['observation'] = both['stages']['rancher']
            path.write_text(json.dumps(both))
            with self.assertRaises(ValueError):
                rpr.write(path, Path(directory) / 'out')

    def test_the_existing_evidence_retention_and_apply_gate_accept_it_unchanged_and_refuse_a_swap(self):
        with tempfile.TemporaryDirectory() as directory:
            digests, out = self.written(directory)
            objects = {}
            store = StoreWith(self.record, objects)
            Chain.transitions, Chain.stages = [], {}
            # The review job retains the sealed bundle under the stage's plan attempt, exactly as for platform and MOSIP.
            bundle_dir = Path(directory) / 'sealed'
            bundle_dir.mkdir()
            (bundle_dir / 'stage.json').write_bytes((Path(directory) / 'stage.json').read_bytes())
            sealed = hosts_review_runner.archive(bundle_dir)
            retained = Path(directory) / 'retained'
            retained.mkdir()
            (retained / 'bundle.tar').write_bytes(sealed)
            chain_stage_output.retain(self.env, 'chain-1', 'rancher', 'plan', 1, retained, ['bundle.tar'], store=store)
            result = chain_plan_evidence.retain(self.env, 'chain-1', 'rancher', 1, out, store=store, state_factory=Chain)
            self.assertEqual((result['plan_sha256'], result['counts']), (digests['plan_sha256'], {'create': 0, 'update': 0, 'delete': 0, 'no-op': 0}))
            self.assertEqual(Chain.transitions[-1][1]['status'], 'planned')
            Chain.stages = {'rancher': [['planned']]}
            claims = Claims()
            prepared = chain_apply.prepare(self.env, 'chain-1', 'rancher', digests['review_sha256'], digests['plan_sha256'],
                                           NOW, Path(directory) / 'apply', actions=self.actions, now=NOW, store=store,
                                           state_factory=Chain, ownership=Owner(), claims=claims,
                                           bundle_sha256=hashlib.sha256(sealed).hexdigest(),
                                           bundle_root=Path(directory) / 'bundle-root')
            self.assertEqual(prepared['plan_sha256'], digests['plan_sha256'])
            approved = json.loads((Path(directory) / 'apply/approved-stage.json').read_bytes())['stages']['rancher']
            self.assertEqual((approved['approved'], approved['authorization_id'], approved['capacity_apply_allowed']),
                             (True, 'chain-1', False))
            # A different plan digest is refused before anything is approved.
            Chain.stages = {'rancher': [['planned']]}
            with self.assertRaises(chain_apply.ApplyRefused):
                chain_apply.prepare(self.env, 'chain-1', 'rancher', digests['review_sha256'], '0' * 64, NOW,
                                    Path(directory) / 'apply2', actions=self.actions, now=NOW, store=store,
                                    state_factory=Chain, ownership=Owner(), claims=Claims(),
                                    bundle_sha256=hashlib.sha256(sealed).hexdigest(),
                                    bundle_root=Path(directory) / 'bundle-root2')
            self.assertFalse((Path(directory) / 'apply2/approved-stage.json').exists())


if __name__ == '__main__':
    unittest.main()
