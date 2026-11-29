"""Tests for retaining plan evidence in the encrypted store."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_plan_evidence as evidence


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Client:
    def __init__(self):
        self.puts = {}

    def put_object(self, **kw):
        assert kw['IfNoneMatch'] == '*' and kw['ServerSideEncryption'] == 'aws:kms'
        if kw['Key'] in self.puts:
            raise RuntimeError('exists')
        self.puts[kw['Key']] = kw['Body']


class Store:
    bucket, account_id = 'bucket', '123456789012'
    kms_key_arn = 'arn:aws:kms:ap-south-1:123456789012:key/k'
    storage_protection_verifier = staticmethod(lambda: True)

    def __init__(self):
        self.client = Client()


class Chain:
    stages, transitions = {}, []

    def __init__(self, *args, **kwargs):
        pass

    def read(self):
        return {'deployment_generation': 'gen-1', 'revision': 'a' * 40, 'stages': Chain.stages}, '"e"', 'v'

    def transition(self, etag, **kwargs):
        Chain.transitions.append(kwargs)


def make(directory, mutate=None):
    plan = {'resource_changes': [
        {'mode': 'managed', 'address': 'aws_instance.main', 'change': {'actions': ['create']}},
        {'mode': 'managed', 'address': 'aws_instance.support', 'change': {'actions': ['create']}},
        {'mode': 'data', 'address': 'data.aws_vpc.x', 'change': {'actions': ['read']}}]}
    binary, document = b'binary-plan-bytes', json.dumps(plan).encode()
    candidate = {'approved': False, 'plan_sha256': sha(binary), 'plan_json_sha256': sha(document),
                 'allowed_addresses': ['aws_instance.main', 'aws_instance.support']}
    if mutate:
        candidate.update(mutate)
    Path(directory, 'prepared.tfplan').write_bytes(binary)
    Path(directory, 'prepared-plan.json').write_bytes(document)
    Path(directory, 'proposed-stage.json').write_text(json.dumps({'stages': {'capacity': candidate}}))


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        Chain.stages, Chain.transitions = {}, []

    def run_retain(self, mutate=None, store=None):
        with tempfile.TemporaryDirectory() as directory:
            make(directory, mutate)
            return evidence.retain('hackathon-small', 'chain-1', 'capacity', 1, directory,
                                   store=store or Store(), state_factory=Chain)

    def test_uploads_the_bound_files_once_under_the_chain_key_and_records_planned(self):
        store = Store()
        result = self.run_retain(store=store)
        prefix = 'environments/hackathon-small/chains/chain-1/capacity/plan/1/'
        self.assertEqual(set(store.client.puts), {prefix + n for n in
                         ('prepared.tfplan', 'prepared-plan.json', 'proposed-stage.json', 'plan-evidence.json')})
        self.assertEqual(result['counts'], {'create': 2, 'update': 0, 'delete': 0, 'no-op': 0})
        self.assertEqual(result['addresses'], ['aws_instance.main', 'aws_instance.support'])
        self.assertEqual(Chain.transitions[0]['status'], 'planned')
        self.assertEqual(Chain.transitions[0]['attempt'], 1)
        manifest = json.loads(store.client.puts[prefix + 'plan-evidence.json'])
        self.assertEqual(manifest['files']['prepared.tfplan']['sha256'], result['plan_sha256'])
        # Additive evidence for the chain evidence record: action counts and the recovery gate decision, never plan content.
        self.assertEqual((manifest['counts'], manifest['recovery_plan_gate']), ({'create': 2, 'update': 0, 'delete': 0, 'no-op': 0}, 'not_applicable'))
        self.assertNotIn('resource_changes', json.dumps(manifest))

    def test_a_plan_that_differs_from_the_recorded_digests_uploads_nothing(self):
        for mutate in ({'plan_sha256': '0' * 64}, {'plan_json_sha256': '0' * 64}, {'approved': True}):
            store = Store()
            Chain.transitions = []
            with self.subTest(mutate=mutate), self.assertRaises(evidence.EvidenceFailure) as caught:
                self.run_retain(mutate, store)
            expected = ('binding_plan_sha256' if 'plan_sha256' in mutate else
                        'binding_plan_json_sha256' if 'plan_json_sha256' in mutate else 'binding_approval')
            self.assertEqual(str(caught.exception), expected)
            self.assertEqual((store.client.puts, Chain.transitions), ({}, []))

    def test_a_pause_plan_review_stage_can_be_retained_under_the_pause_chain_attempt(self):
        store = Store()
        with tempfile.TemporaryDirectory() as directory:
            make(directory)
            result = evidence.retain('hackathon-small', 'chain-1', 'pause', 1, directory,
                                     store=store, state_factory=Chain, review_stage='capacity')
        prefix = 'environments/hackathon-small/chains/chain-1/pause/plan/1/'
        self.assertEqual(result['stage'], 'pause')
        self.assertEqual(result['counts'], {'create': 2, 'update': 0, 'delete': 0, 'no-op': 0})
        self.assertEqual(Chain.transitions[0]['stage'], 'pause')
        self.assertIn(prefix + 'plan-evidence.json', store.client.puts)

    def test_a_missing_review_stage_has_a_specific_safe_failure_label(self):
        with tempfile.TemporaryDirectory() as directory:
            make(directory)
            path = Path(directory, 'proposed-stage.json')
            path.write_text(json.dumps({'stages': {}}))
            with self.assertRaises(evidence.EvidenceFailure) as caught:
                evidence.retain('hackathon-small', 'chain-1', 'pause', 1, directory,
                                store=Store(), state_factory=Chain, review_stage='capacity')
        self.assertEqual(str(caught.exception), 'binding_review_stage')

    def test_an_out_of_order_attempt_is_refused_after_upload_and_not_recorded(self):
        Chain.stages = {'capacity': [['planned']]}
        with self.assertRaises(evidence.EvidenceFailure) as caught:
            self.run_retain()
        self.assertEqual(str(caught.exception), 'state_transition')
        self.assertEqual(Chain.transitions, [])

    def test_a_second_upload_of_the_same_attempt_cannot_overwrite(self):
        store = Store()
        self.run_retain(store=store)
        with self.assertRaises(evidence.EvidenceFailure) as caught:
            self.run_retain(store=store)
        self.assertEqual(str(caught.exception), 'upload')


if __name__ == '__main__':
    unittest.main()
