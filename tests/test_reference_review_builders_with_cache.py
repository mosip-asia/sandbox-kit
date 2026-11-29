"""The real reference review builders run against the directory the real cache fill produces.

Regression for run 44983777911: `obs_review` failed with FileNotFoundError for the NFS CSI chart. The runner tests replace the
builders with fakes and skip the cache fill, and the real-builder tests need private data, so the fill and the builders had never
met offline. Here they meet with the real lock, the real observation and Rancher records and the real cache fill. Only bytes are
synthetic: each cached object is the marker `digest:<sha>`, and `hashlib` is shimmed in the cache modules so that the marker hashes to
its digest, which keeps every digest check in `materialize_*` live (a tampered object is refused)."""
import datetime as dt
import json
from pathlib import Path
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import artifact_cache as ac
import kit_machines as km
import reference_review_runner as rrr
import reference_stage_inputs as rsi
import reference_template as rt
from test_reference_cache_fill import CSI, ENV, Handle, SHIM, cache_of, fill, lock as load_lock

NOW = dt.datetime(2026, 11, 22, 12, 0, tzinfo=dt.timezone.utc)
HANDOFF = json.dumps({'cluster_id': 'c-m-fixture'}).encode()
HTTP = (KIT / 'terraform/upstream/rancher-http-artifacts.json').read_bytes()


def compiled_tree(root, lock):
    """A compiled-inputs tree with the names the real compiler writes (one small JSON per release); the content is not what is tested."""
    root = Path(root)
    external = set(rsi.locked_charts(lock, 'external')) | {'bootstrap', 'postgres-credential'}
    groups = {'prerequisites': set(rsi.locked_charts(lock, 'prereq')) | {'istio-operator', 'global', 'mesh', 'httpbin', 'logging-init', 'inputs'},
              'external': external,
              'observation': {'ingress-nginx', 'rancher', 'keycloak'},
              'mosip': set(rsi.locked_charts(lock, 'mosip'))}
    for group, names in groups.items():
        (root / group).mkdir(parents=True)
        for name in names:
            (root / group / (name + '.json')).write_text(json.dumps({'namespace': name, 'release': name}))
    (root / 'kit-configuration.json').write_text(json.dumps({'cluster_id': 'c-m-fixture'}))
    (root / 'iam-contract.json').write_text(json.dumps({'roles': []}))
    (root / 'schema-contracts.json').write_text(json.dumps({'lock_sha256': 'x', 'contracts': {'mosip_master': {}, 'mosip_kernel': {}}}))
    return root


class Fixture:
    lock = None

    @classmethod
    def build(cls, directory, *, fill_cache=True, mutate=None):
        lock = load_lock()
        records = json.loads((KIT / 'terraform/upstream/observation-artifacts.json').read_text())
        extras = ac.reference_extra_entries(KIT)
        store = cache_of(lock, extras)
        if mutate:
            mutate(store)
        cache = Path(directory) / 'cache'
        if fill_cache:
            fill(store, cache, lock)
        else:
            cache.mkdir()
        compiled = compiled_tree(Path(directory) / 'compiled', lock)
        return lock, records, cache, compiled


class RealBuildersWithTheRealCacheFill(unittest.TestCase):
    def observation(self, lock, records, cache, compiled):
        return rt.observation_review(ENV, km.contract_configuration(ENV), compiled, lock, records, cache, b'{"obs": 1}', 'k' * 64, b'digest',
                                     HTTP, 'f' * 64, 'abc', NOW)

    def rancher(self, lock, cache):
        return rt.rancher_review(ENV, cache, b'{}', b'{}', b'key', b'crt', 'k' * 64, b'digest', HTTP, 'f' * 64, 'abc', NOW)

    def platform(self, lock, records, cache, compiled):
        return rt.platform_review(ENV, km.contract_configuration(ENV), compiled, lock, records, cache, HANDOFF, b'{"external": 1}', 'k' * 64,
                                  b'digest', HTTP, 'abc', NOW)

    def mosip(self, lock, cache, compiled):
        contract = json.dumps({'cluster': 'main', 'cluster_uid': 'REPLACE-WITH-LIVE-CLUSTER-UID', 'resources': [{'kind': 'Deployment'}]}).encode()
        observation = json.dumps({'cluster': 'observ', 'cluster_uid': 'REPLACE-WITH-LIVE-CLUSTER-UID', 'resources': [{'kind': 'Deployment'}]}).encode()
        return rt.mosip_review(ENV, km.contract_configuration(ENV), compiled, lock, cache, HANDOFF, json.dumps({'version': 'v', 'source': {'schema_packet_sha256': 'f' * 64}, 'tables': {}}).encode(), 'k' * 64, b'digest', 'abc', NOW,
                               workload_contract=contract, observation_workload_contract=observation)

    def test_the_observation_review_builds_from_the_filled_cache_and_binds_the_storage_chart(self):
        with tempfile.TemporaryDirectory() as directory:
            lock, records, cache, compiled = Fixture.build(directory)
            review, files = self.observation(lock, records, cache, compiled)
        paths = {row['path'] for row in review['stages']['observation']['bound_files']}
        self.assertIn(rt.BUNDLE + 'charts/' + CSI + '.tgz', paths)

    def test_every_reference_stage_builds_from_the_filled_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            lock, records, cache, compiled = Fixture.build(directory)
            self.assertIn('observation', self.observation(lock, records, cache, compiled)[0]['stages'])
            self.assertIn('rancher', self.rancher(lock, cache)[0]['stages'])
            self.assertIn('platform', self.platform(lock, records, cache, compiled)[0]['stages'])
            self.assertIn('mosip', self.mosip(lock, cache, compiled)[0]['stages'])

    def test_the_old_cache_fill_fails_exactly_as_the_live_run_did(self):
        def old_fill(handle, environment, lock, cache):
            ac.materialize_charts(handle.client, handle.bucket, handle.account_id, environment, lock, cache)
            ac.materialize_reference_extras(handle.client, handle.bucket, handle.account_id, environment, cache)
            helm = next(r for r in lock['foundation_artifacts'] if r.get('name') == 'helm' and r.get('platform') == 'linux-amd64')
            (Path(cache) / helm['cache_filename']).write_bytes(b'helm')
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(rrr, '_fill_cache', old_fill):
            lock, records, cache, compiled = Fixture.build(directory)
            with self.assertRaises(FileNotFoundError) as caught:
                self.observation(lock, records, cache, compiled)
            self.assertIn(CSI, str(caught.exception))
            with self.assertRaises(FileNotFoundError) as caught:
                self.platform(lock, records, cache, compiled)
            self.assertIn(CSI, str(caught.exception))

    def test_a_missing_storage_chart_is_refused_before_any_builder_runs(self):
        def drop(store):
            del store.versions[ac.object_key(ENV, CSI)]
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, 'lacks csi-driver-nfs'):
                Fixture.build(directory, mutate=drop)

    def test_a_tampered_storage_chart_is_refused_before_any_builder_runs(self):
        def tamper(store):
            store.replace_latest(ac.object_key(ENV, CSI), b'digest:' + b'0' * 64)
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, 'differs from its locked digest'):
                Fixture.build(directory, mutate=tamper)

    def test_a_missing_or_tampered_extra_or_chart_is_refused_by_the_same_fill(self):
        lock = load_lock()
        extras = ac.reference_extra_entries(KIT)
        chart = next(c for c in lock['charts'] if c.get('url'))
        for label, key, change in (('extra missing', extras[0]['sha256'], None), ('extra tampered', extras[0]['sha256'], b'digest:' + b'1' * 64),
                                   ('chart missing', chart['sha256'], None), ('chart tampered', chart['sha256'], b'digest:' + b'2' * 64)):
            with self.subTest(label), tempfile.TemporaryDirectory() as directory:
                store = cache_of(lock, extras)
                if change is None:
                    del store.versions[ac.object_key(ENV, key)]
                else:
                    store.replace_latest(ac.object_key(ENV, key), change)
                with self.assertRaises(ValueError):
                    fill(store, Path(directory) / 'cache', lock)


if __name__ == '__main__':
    unittest.main()
