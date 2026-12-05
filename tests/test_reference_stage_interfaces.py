"""The reference stage-to-stage interfaces, with the real review builders and the real `cluster_handoff`, for all four cluster stages.

Audit of the path after the hosts stage: for Observation, Rancher, platform and MOSIP this builds the real review from the real lock and
records, places the pinned kubectl as the chain runner does, runs the real `cluster_handoff` against retained outputs shaped like the
ones the workflows retain, seals the bundle as the review job does, restores it as the plan job does, and checks what the next stage reads.

REAL: reference_template builders, reference_chain_builders.place_kubectl, review_preparation.cluster_handoff (including the MOSIP
masterdata window, the onboarder correction and the destroy guard), hosts_review_runner.archive, hosts_apply.extract, the bound-file
digests. SIMULATED: the retained stage outputs (the fake `fetch_for`), the live cluster identity (`cluster_uid`), the kubectl binary
(a stand-in with the pinned digest), the compiled-inputs tree (small JSON with the real names), the masterdata and workload contracts
(minimal documents). NOT proven: Terraform, AWS, Kubernetes, Helm, the retained-store reads, any live behaviour."""
import datetime as dt
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import hosts_apply
import hosts_review_runner
import kit_machines as km
import reference_chain_builders as rcb
import reference_review_runner as rrr
import reference_runtime
import reference_template as rt
import review_preparation as rp
from test_reference_cache_fill import ENV
from test_reference_handoff_kubectl import KUBECTL, SHA, builders_with
from test_reference_review_builders_with_cache import HTTP, NOW, Fixture

BUNDLE = rt.BUNDLE
PLACEHOLDER = rcb.PLACEHOLDER_CLUSTER
NEW_CLUSTER = 'c-vwxyz'
CONFIG_SERVER = 'server: https://10.0.9.9:6443\n'
RUNS = {'hosts': 1001, 'capacity': 2001, 'rancher': 3001, 'platform': 4001}
BINDS = rrr.BINDS


def retained_outputs():
    """What each stage's workflow retains, by (stage, name). The names are tied to the workflows by `Workflows` below."""
    kube = 'apiVersion: v1\nclusters:\n- cluster:\n    ' + CONFIG_SERVER
    return {('hosts', 'hosts/main.kubeconfig'): kube, ('hosts', 'hosts/observ.kubeconfig'): kube,
            ('hosts', 'hosts/postgres.password'): 'A' * 32 + '\n', ('capacity', 'foundation-inventory.json'): '{"hosts": {}}\n',
            ('rancher', 'rancher-handoff.json'): json.dumps({'cluster_id': NEW_CLUSTER}),
            ('platform', 'platform-first-initialization.json'): json.dumps({'status': 'passed', 'seconds': 600})}


class Chain:
    """One offline chain: the locked inputs, the real builders' reviews, and a recording fake of the retained outputs."""
    def __init__(self, root, outputs=None, uid='live-uid'):
        self.root, self.uid, self.asked = Path(root), uid, []
        self.lock, self.records, self.cache, self.compiled = Fixture.build(root)
        (self.compiled / 'kit-configuration.json').write_text(json.dumps({'cluster_id': PLACEHOLDER}))
        # the one compiled MOSIP input the handoff edits (the onboarder's ida module correction) needs its real shape
        (self.compiled / 'mosip/partner-onboarder.json').write_text(json.dumps(
            {'namespace': 'partner-onboarder', 'release': 'partner-onboarder', 'sets': {'onboarding.modules[0].name': 'ida', 'onboarding.modules[0].enabled': False}}))
        self.outputs = retained_outputs() if outputs is None else outputs
        self.kubectl = self.root / 'kubectl-download'
        self.kubectl.write_bytes(KUBECTL)

    def review(self, stage):
        handoff = json.dumps({'cluster_id': PLACEHOLDER}).encode()
        contract = json.dumps({'cluster': 'main', 'cluster_uid': 'REPLACE-WITH-LIVE-CLUSTER-UID', 'resources': [{'kind': 'Deployment'}]}).encode()
        observation = json.dumps({'cluster': 'observ', 'cluster_uid': 'REPLACE-WITH-LIVE-CLUSTER-UID', 'resources': [{'kind': 'Deployment'}]}).encode()
        configuration = km.contract_configuration(ENV)
        if stage == 'observation':
            return rt.observation_review(ENV, configuration, self.compiled, self.lock, self.records, self.cache, b'{"o": 1}', SHA, b'digest',
                                         HTTP, 'f' * 64, 'abc', NOW)
        if stage == 'rancher':
            return rt.rancher_review(ENV, self.cache, b'{}', b'{}', b'key', b'crt', SHA, b'digest', HTTP, 'f' * 64, 'abc', NOW)
        if stage == 'platform':
            return rt.platform_review(ENV, configuration, self.compiled, self.lock, self.records, self.cache, handoff, b'{"external": 1}', SHA,
                                      b'digest', HTTP, 'abc', NOW)
        masterdata = json.dumps({'version': 'v', 'source': {'schema_packet_sha256': 'f' * 64}, 'tables': {}}).encode()
        return rt.mosip_review(ENV, configuration, self.compiled, self.lock, self.cache, handoff, masterdata, SHA, b'digest', 'abc', NOW,
                               workload_contract=contract, observation_workload_contract=observation)

    def build(self, stage):
        """The runner's own sequence: build, place kubectl, (handoff is a separate call so tests can intervene)."""
        review, files = self.review(stage)
        directory = self.root / ('review-' + stage)
        rt.write_review(review, files, directory)
        builders_with(self.kubectl, SHA).place_kubectl(directory)
        return directory

    def fetch_for(self, run_id):
        run = int(run_id)
        stage = next(name for name, base in RUNS.items() if base == run)

        def fetch(name, target):
            self.asked.append((stage, name))
            if (stage, name) not in self.outputs:
                raise FileNotFoundError('the chain did not retain ' + name)         # what the retained-store read does
            Path(target).write_text(self.outputs[(stage, name)])
        return fetch

    def handoff(self, stage, directory, cluster_uid=None, **options):
        review = json.loads((directory / 'stage.json').read_text())
        detail = 'x'.join(str(RUNS[name]) for name in BINDS[stage])
        return rp.cluster_handoff(review, directory, detail, self.fetch_for, cluster_uid or (lambda tool, kubeconfig: self.uid),
                                  object_time=lambda run, name: NOW - dt.timedelta(hours=2), now=NOW, **options)


class Interfaces(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.chain = Chain(self.tmp.name)

    def stage_of(self, review):
        return next(iter(review['stages'].values()))

    # ---- every stage: handoff, seal, restore ------------------------------------------------------------------------------------
    def test_each_stage_hands_off_seals_restores_and_every_bound_file_is_where_the_next_stage_reads_it_with_its_digest(self):
        for stage in ('observation', 'rancher', 'platform', 'mosip'):
            with self.subTest(stage):
                chain = Chain(Path(self.tmp.name) / stage)
                directory = chain.build(stage)
                if stage == 'mosip':
                    chain.build('platform')                                        # the real runner builds these as prerequisites
                rebound = chain.handoff(stage, directory)
                raw = (json.dumps(rebound, indent=2) + '\n').encode()
                (directory / 'stage.json').write_bytes(raw)
                sealed = hosts_review_runner.archive(directory)
                restored = Path(self.tmp.name).resolve() / ('restored-' + stage)
                old = os.umask(0o077)                                                  # chain_restore's own umask and root creation
                try:
                    restored.mkdir(parents=True, exist_ok=True, mode=0o700)
                    hosts_apply.extract(sealed, restored)                               # what chain_restore does in the plan job
                finally:
                    os.umask(old)
                review = json.loads((restored / 'stage.json').read_text())
                self.assertEqual(review, rebound)
                rows = [r for s in review['stages'].values() for r in s['bound_files']]
                under = [r for r in rows if r['path'].startswith(BUNDLE)]
                self.assertTrue(under)
                for row in under:
                    path = restored / row['path'][len(BUNDLE):]
                    self.assertTrue(path.is_file(), row['path'])
                    self.assertEqual(rt.file_digest(path), row['sha256'], row['path'])
                    reference_runtime.read_bound(path, row['sha256'], private=row['private'])     # the plan/apply jobs' own check: regular, private, unchanged
                for row in rows:                                                     # the Kit's own sources the stage executes are bound by digest
                    if row['path'].startswith(rt.SOURCE):
                        source = KIT / row['path'][len(rt.SOURCE):]
                        self.assertTrue(source.is_file(), row['path'])
                        self.assertEqual(rt.file_digest(source), row['sha256'], row['path'])
                tool = self.stage_of(review).get('bootstrap', {}).get('kubernetes', {}).get('kubectl')
                if tool:
                    self.assertEqual(rt.file_digest(restored / tool['path'][len(BUNDLE):]), tool['sha256'])

    def test_every_output_a_handoff_asks_the_chain_for_is_one_the_chain_retains(self):
        retained = set(retained_outputs())
        for stage in ('observation', 'rancher', 'platform', 'mosip'):
            chain = Chain(Path(self.tmp.name) / stage)
            directory = chain.build(stage)
            if stage == 'mosip':
                chain.build('platform')
            chain.handoff(stage, directory)
            self.assertLessEqual(set(chain.asked), retained, stage)

    def test_the_live_cluster_identities_are_bound_for_both_clusters_and_the_mosip_contract_names_the_main_one(self):
        chain = Chain(Path(self.tmp.name) / 'mosip')
        directory = chain.build('mosip')
        chain.build('platform')
        uids = {}
        review = chain.handoff('mosip', directory, cluster_uid=lambda tool, kubeconfig: uids.setdefault(Path(kubeconfig).name, 'uid-' + Path(kubeconfig).name))
        stage = self.stage_of(review)
        self.assertEqual(stage['bootstrap']['kubernetes']['cluster_uids'], {'main': 'uid-main.kubeconfig', 'observ': 'uid-observ.kubeconfig'})
        contract = json.loads((directory / stage['bootstrap']['workload_contract']['path'][len(BUNDLE):]).read_text())
        self.assertEqual(contract['cluster_uid'], 'uid-main.kubeconfig')

    def test_the_platform_review_replaces_the_placeholder_rancher_cluster_everywhere_it_is_bound(self):
        directory = self.chain.build('platform')
        before = [p for p in directory.rglob('*') if p.is_file() and PLACEHOLDER.encode() in p.read_bytes()]
        self.assertTrue(before)                                                       # the placeholder really is carried by bound inputs
        review = self.chain.handoff('platform', directory)
        after = [p for p in directory.rglob('*') if p.is_file() and PLACEHOLDER.encode() in p.read_bytes()]
        self.assertEqual(after, [])
        self.assertTrue(any(NEW_CLUSTER.encode() in p.read_bytes() for p in directory.rglob('*') if p.is_file()))
        rows = [r for r in self.stage_of(review)['bound_files'] if r['path'].startswith(BUNDLE)]
        self.assertTrue(all(rt.file_digest(directory / r['path'][len(BUNDLE):]) == r['sha256'] for r in rows))

    def test_the_mosip_masterdata_window_is_derived_from_the_platform_first_initialization_and_precedes_now(self):
        chain = Chain(Path(self.tmp.name) / 'mosip')
        directory = chain.build('mosip')
        chain.build('platform')
        review = chain.handoff('mosip', directory)
        window = self.stage_of(review)['bootstrap']['masterdata']['window']
        if isinstance(window, dict) and 'path' in window:
            window = json.loads((directory / window['path'][len(BUNDLE):]).read_text())
        end = NOW - dt.timedelta(hours=2)
        self.assertEqual(dt.datetime.fromisoformat(window['seed_not_before']), end - dt.timedelta(seconds=600) - dt.timedelta(minutes=10))
        self.assertLessEqual(dt.datetime.fromisoformat(window['seed_not_after']), NOW)
        self.assertEqual(dt.datetime.fromisoformat(window['not_before']), NOW)

    # ---- failure at a boundary: fail closed, name the missing thing, expose nothing -------------------------------------------------
    def test_a_stage_whose_prior_output_was_never_retained_stops_with_the_missing_name_and_binds_nothing(self):
        for stage, missing in (('platform', ('rancher', 'rancher-handoff.json')), ('observation', ('hosts', 'hosts/observ.kubeconfig')),
                               ('mosip', ('platform', 'platform-first-initialization.json'))):
            with self.subTest(stage, missing=missing):
                outputs = retained_outputs()
                del outputs[missing]
                chain = Chain(Path(self.tmp.name) / ('gap-' + stage), outputs)
                directory = chain.build(stage)
                if stage == 'mosip':
                    chain.build('platform')
                with self.assertRaises(FileNotFoundError) as caught:
                    chain.handoff(stage, directory)
                self.assertIn(missing[1], str(caught.exception))

    def test_the_receipt_the_real_command_runner_writes_is_what_the_mosip_masterdata_window_reads(self):
        import subprocess
        from unittest import mock
        work = Path(self.tmp.name).resolve() / 'commands'
        deadline = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=2)).isoformat()
        with mock.patch.dict(os.environ, {'KIT_OPERATION_GUARD': 'environment/' + ENV}):
            commands = reference_runtime.Commands(work, deadline, ENV, run=lambda argv, **kw: subprocess.CompletedProcess(argv, 0, b'', b''))
            commands.invoke('platform-first-initialization', ['terraform', 'apply'])            # the phase name `initialize_stage` applies under
        outputs = retained_outputs()
        outputs[('platform', 'platform-first-initialization.json')] = (work / 'platform-first-initialization.json').read_text()
        chain = Chain(Path(self.tmp.name) / 'receipt', outputs)
        directory = chain.build('mosip')
        chain.build('platform')
        review = chain.handoff('mosip', directory)                                               # accepts it: status passed, numeric seconds
        self.assertIn('masterdata', self.stage_of(review)['bootstrap'])

    def test_a_malformed_prior_output_is_refused(self):
        cases = {('rancher', 'rancher-handoff.json'): json.dumps({'cluster_id': 'not-a-cluster'}),
                 ('hosts', 'hosts/postgres.password'): 'short\n',
                 ('platform', 'platform-first-initialization.json'): json.dumps({'status': 'failed', 'seconds': 5})}
        for key, value in cases.items():
            with self.subTest(key):
                outputs = retained_outputs()
                outputs[key] = value
                stage = 'mosip' if key[0] == 'platform' else 'platform'
                chain = Chain(Path(self.tmp.name) / ('bad-' + key[1].replace('/', '-')), outputs)
                directory = chain.build(stage)
                if stage == 'mosip':
                    chain.build('platform')
                with self.assertRaises(ValueError):
                    chain.handoff(stage, directory)

    def test_a_handoff_failure_message_never_contains_a_retained_value(self):
        outputs = retained_outputs()
        outputs[('hosts', 'hosts/postgres.password')] = 'S3cretPasswordValue-1234567890\n' + '!'              # fails the password pattern
        chain = Chain(Path(self.tmp.name) / 'leak', outputs)
        directory = chain.build('platform')
        with self.assertRaises(ValueError) as caught:
            chain.handoff('platform', directory)
        self.assertNotIn('S3cretPasswordValue', str(caught.exception))

    def test_a_cluster_other_than_the_one_the_contract_was_built_for_is_refused(self):
        chain = Chain(Path(self.tmp.name) / 'mosip')
        directory = chain.build('mosip')
        chain.build('platform')
        stage = json.loads((directory / 'stage.json').read_text())['stages']['mosip']
        contract = stage['bootstrap']['workload_contract']['path']
        self.assertTrue(contract.startswith(rp.BUNDLE))
        path = directory / contract[len(rp.BUNDLE):]
        path.write_text(json.dumps({'cluster': 'main', 'cluster_uid': 'some-other-cluster', 'resources': []}))
        with self.assertRaises(ValueError):
            chain.handoff('mosip', directory)


class Workflows(unittest.TestCase):
    """The names the handoffs fetch are the names the workflows retain, read from the workflow text (not from the test's own fake)."""
    @staticmethod
    def retained_by(workflow):
        text = (KIT / '.github/workflows' / workflow).read_text()
        return set(re.findall(r'--file ([A-Za-z0-9_./-]+)', text))

    def test_the_retained_names_cover_everything_the_stages_ask_for(self):
        hosts = self.retained_by('sandbox-kit-chain-hosts-apply.yml')
        capacity = self.retained_by('sandbox-kit-chain-capacity-apply.yml')
        cluster = self.retained_by('sandbox-kit-chain-cluster-apply.yml')
        self.assertLessEqual({'hosts/main.kubeconfig', 'hosts/observ.kubeconfig', 'hosts/postgres.password'}, hosts)
        self.assertIn('foundation-inventory.json', capacity)
        self.assertLessEqual({'rancher-handoff.json', 'platform-first-initialization.json'}, cluster)
        self.assertEqual({name for _, name in retained_outputs()}, {n for n in hosts | capacity | cluster
                                                                      if n in {name for _, name in retained_outputs()}})


if __name__ == '__main__':
    unittest.main()
