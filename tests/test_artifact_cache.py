"""Tests for the immutable content-addressed artifact cache."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))

import artifact_cache as ac

ENV, BUCKET, ACCOUNT, KMS = 'e1', 'bucket', '123456789012', 'arn:aws:kms:ap-south-1:123456789012:key/k'


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Conflict(Exception):
    response = {'Error': {'Code': 'PreconditionFailed'}}


class Client:
    def __init__(self):
        self.objects = {}

    def put_object(self, **kw):
        if kw['IfNoneMatch'] != '*' or kw['ServerSideEncryption'] != 'aws:kms':
            raise AssertionError('writes must be conditional and encrypted')
        if kw['Key'] in self.objects:
            raise Conflict()
        self.objects[kw['Key']] = kw['Body']

    def get_object(self, **kw):
        return {'Body': io.BytesIO(self.objects[kw['Key']])}

    def list_object_versions(self, **kw):
        rows = [{'Key': k, 'IsLatest': True, 'Size': len(v)} for k, v in self.objects.items() if k.startswith(kw['Prefix'])]
        return {'Versions': rows, 'IsTruncated': False}


BLOBS = {'https://x/a.tgz': b'chart-a', 'https://x/helm.tgz': b'helm-bytes', 'https://x/r.sh': b'rke2'}


def lock():
    return {'charts': [{'chart': 'a', 'version': '1', 'sha256': sha(b'chart-a'), 'bytes': 7, 'url': 'https://x/a.tgz'},
                       {'chart': 'g', 'version': '1', 'sha256': 'f' * 64, 'bytes': 3, 'git_path': 'p'}],
            'foundation_artifacts': [
                {'type': 'tool', 'name': 'helm', 'platform': 'linux-amd64', 'sha256': sha(b'helm-bytes'), 'url': 'https://x/helm.tgz'},
                {'type': 'tool', 'name': 'helm', 'platform': 'darwin-arm64', 'sha256': 'e' * 64, 'url': 'https://x/mac.tgz'},
                {'type': 'installer_source', 'name': 'rke2', 'sha256': sha(b'rke2'), 'url': 'https://x/r.sh'},
                {'type': 'source', 'path': 'p', 'revision': 'r', 'sha256': 'd' * 64}]}


class ArtifactCacheTests(unittest.TestCase):
    def setUp(self):
        self.lock_bytes = json.dumps(lock()).encode()
        self.client = Client()

    def populate(self, fetch=lambda url: BLOBS[url]):
        return ac.populate(self.client, BUCKET, ACCOUNT, KMS, ENV, self.lock_bytes, fetch=fetch)

    def test_expected_entries_cover_url_blobs_only_and_name_git_charts(self):
        entries, git = ac.expected_entries(lock())
        self.assertEqual({e['name'] for e in entries}, {'a-1', 'helm-linux-amd64', 'rke2-'})
        self.assertEqual(git, ['g'])

    def test_populate_then_verify_and_report_uncovered(self):
        first = self.populate()
        self.assertEqual((first['stored'], first['reused'], first['entries'], first['fetched']), (3, 0, 3, 3))
        self.assertEqual(ac.verify(self.client, BUCKET, ACCOUNT, ENV, self.lock_bytes),
                         {'entries': 3, 'uncovered': ['os_packages'], 'unaccounted': []})

    def test_rerun_reuses_and_never_replaces(self):
        self.populate()
        before = dict(self.client.objects)
        self.assertEqual(self.populate()['reused'], 3)
        self.assertEqual(self.client.objects, before)

    def test_digest_mismatch_is_refused_before_any_write(self):
        with self.assertRaises(ValueError):
            self.populate(fetch=lambda url: b'tampered')
        self.assertEqual(self.client.objects, {})

    def test_tampered_stored_object_fails_readback_on_rerun(self):
        self.populate()
        self.client.objects[ac.object_key(ENV, sha(b'chart-a'))] = b'tampered'
        with self.assertRaises(ValueError):
            self.populate()

    def test_verify_refuses_missing_object_manifest_drift_and_truncation(self):
        self.populate()
        key = ac.object_key(ENV, sha(b'rke2'))
        saved = self.client.objects.pop(key)
        with self.assertRaises(ValueError):
            ac.verify(self.client, BUCKET, ACCOUNT, ENV, self.lock_bytes)
        self.client.objects[key] = saved
        other = lock()
        other['charts'][0]['sha256'] = 'c' * 64
        with self.assertRaises(Exception):
            ac.verify(self.client, BUCKET, ACCOUNT, ENV, json.dumps(other).encode())
        self.client.list_object_versions = lambda **kw: {'Versions': [], 'IsTruncated': True}
        with self.assertRaises(ValueError):
            ac.verify(self.client, BUCKET, ACCOUNT, ENV, self.lock_bytes)

    def test_os_packages_come_from_the_hash_bound_uri_log(self):
        inputs = ac.os_input_bytes(KIT)
        entries = ac.os_entries(*inputs)
        self.assertEqual(len(entries), 261)
        self.assertTrue(all(e['url'].startswith('https://') and ac.SHA.fullmatch(e['sha256']) for e in entries))
        with self.assertRaises(ValueError):
            ac.os_entries(inputs[0], inputs[1] + b'\n')
        manifest = ac.build_manifest('e1', b'{"charts":[],"foundation_artifacts":[]}',
                                     {'charts': [], 'foundation_artifacts': []}, inputs)
        self.assertEqual(manifest['uncovered'], [])
        self.assertEqual(len(manifest['entries']), 261)
        other = ac.build_manifest('e1', b'{"charts":[],"foundation_artifacts":[]}',
                                  {'charts': [], 'foundation_artifacts': []})
        self.assertNotEqual(ac.manifest_id(manifest), ac.manifest_id(other))
        self.assertEqual(other['uncovered'], ['os_packages'])

    def test_the_manifest_identity_tracks_the_artifact_entries_and_not_the_rest_of_the_lock(self):
        base = lock()
        same = json.loads(json.dumps(base))
        same['reference_platform'] = {'source_hashes': {'x.py': 'f' * 64}}   # unrelated edit
        same['charts'][0]['uses'] = ['somewhere']
        self.assertEqual(ac.lock_digest(json.dumps(base).encode()), ac.lock_digest(json.dumps(same).encode()))
        for edit in (lambda d: d['charts'][0].update(sha256='1' * 64),
                     lambda d: d['charts'][0].update(url='https://x/other.tgz'),
                     lambda d: d['foundation_artifacts'][0].update(sha256='2' * 64)):
            changed = json.loads(json.dumps(base))
            edit(changed)
            self.assertNotEqual(ac.lock_digest(json.dumps(base).encode()), ac.lock_digest(json.dumps(changed).encode()))

    def test_the_hosts_artifacts_recorded_only_by_digest_are_accounted_for_or_refused(self):
        real = json.loads((KIT / 'upstream-lock.json').read_bytes())
        entries, _ = ac.expected_entries(real, ac.os_input_bytes(KIT))
        rke2 = {e['name']: e for e in entries if e['kind'] == 'rke2_release'}
        self.assertEqual(set(rke2), set(ac.RKE2_RELEASE_FILES))
        for name, entry in rke2.items():
            self.assertTrue(entry['url'].startswith('https://github.com/rancher/rke2/releases/download/'))
            self.assertTrue(entry['url'].endswith('/' + name.rsplit('/', 1)[-1]))
            self.assertEqual(entry['sha256'], real['foundation_test']['artifact_hashes'][name])
        hashes = {e['sha256'] for e in entries}
        self.assertTrue(set(real['foundation_test']['artifact_hashes'].values()) <= hashes)
        unknown = json.loads(json.dumps(real))
        unknown['foundation_test']['artifact_hashes']['mystery.bin'] = 'a' * 64
        # A new, unlisted artifact is reported and does not stop anything.
        self.assertEqual(ac.unaccounted(unknown, ac.os_input_bytes(KIT)), ['mystery.bin'])
        entries2, _ = ac.expected_entries(unknown, ac.os_input_bytes(KIT))
        self.assertEqual(len(entries2), len(entries))
        manifest = ac.build_manifest('e1', json.dumps(unknown).encode(), unknown, ac.os_input_bytes(KIT))
        self.assertNotIn('unaccounted', manifest)   # never stored: a stored manifest must stay valid as the lock grows
        self.assertEqual(ac.unaccounted(real, ac.os_input_bytes(KIT)), [])

    def test_a_manifest_stored_before_a_new_artifact_appeared_still_verifies_and_reports_it(self):
        self.populate()
        grown = lock()
        grown['foundation_test'] = {'artifact_hashes': {'new.bin': 'a' * 64}}
        result = ac.verify(self.client, BUCKET, ACCOUNT, ENV, json.dumps(grown).encode())
        self.assertEqual(result['unaccounted'], ['new.bin'])

    def test_real_lock_yields_distinct_https_blobs(self):
        real = json.loads((KIT / 'upstream-lock.json').read_bytes())
        entries, git = ac.expected_entries(real, ac.os_input_bytes(KIT))
        self.assertGreater(len(entries), 80)
        self.assertEqual(len({e['sha256'] for e in entries}), len(entries))
        self.assertTrue(all(e['url'].startswith('https://') for e in entries))
        supplemental = json.loads((KIT / 'terraform/esignet-lock.json').read_bytes())['charts']
        self.assertTrue({row['sha256'] for row in supplemental} <= {entry['sha256'] for entry in entries})
        self.assertEqual({row['sha256'] for row in ac.supplemental_chart_rows(real)},
                         {row['sha256'] for row in supplemental})

    def test_materialize_copies_verified_supplemental_charts_from_the_protected_cache(self):
        from unittest.mock import patch
        payload = b'eSignet chart bytes'
        digest = sha(payload)
        row = {'chart': 'softhsm', 'release': 'softhsm-esignet', 'version': '12.0.1',
               'sha256': digest, 'cache_filename': digest + '.tgz', 'url': 'https://x/softhsm.tgz'}
        self.client.objects[ac.object_key(ENV, digest)] = payload
        with tempfile.TemporaryDirectory() as temporary, patch.object(ac, 'supplemental_chart_rows', return_value=[row]):
            destination = Path(temporary) / 'charts'
            ac.materialize_charts(self.client, BUCKET, ACCOUNT, ENV,
                                  {'charts': [], 'foundation_artifacts': []}, destination)
            self.assertEqual((destination / row['cache_filename']).read_bytes(), payload)


class ReferenceExtrasTests(unittest.TestCase):
    """The Rancher wheels and observation charts are pinned in their own records, outside the lock manifest."""

    def setUp(self):
        self.client = Client()
        self.entries = ac.reference_extra_entries(KIT)

    def records(self, directory):
        # The real pinned bytes are public downloads, so the offline tests use a temporary records tree whose entries
        # carry the digests of known content.
        root = Path(directory)
        (root / 'terraform/upstream').mkdir(parents=True)
        self.contents = {'https://x/rancher.tgz': b'rancher-chart', 'https://x/nginx.tgz': b'nginx-chart',
                         'https://x/a.whl': b'wheel-a', 'https://x/b.whl': b'wheel-b', 'https://x/kubectl': b'kubectl-bytes'}
        (root / ac.KUBECTL_RECORD).write_text(json.dumps({'name': 'kubectl', 'version': 'v1', 'url': 'https://x/kubectl',
                                                          'sha256': sha(b'kubectl-bytes'), 'bytes': 13}))
        (root / ac.REFERENCE_RECORDS[0]).write_text(json.dumps({'charts': [
            {'name': 'rancher', 'version': '1', 'url': 'https://x/rancher.tgz', 'sha256': sha(b'rancher-chart'), 'bytes': 13},
            {'name': 'ingress-nginx', 'version': '2', 'url': 'https://x/nginx.tgz', 'sha256': sha(b'nginx-chart'), 'bytes': 11}]}))
        (root / ac.REFERENCE_RECORDS[1]).write_text(json.dumps({'wheels': [
            {'name': 'a', 'version': '1', 'url': 'https://x/a.whl', 'sha256': sha(b'wheel-a'), 'bytes': 7},
            {'name': 'b', 'version': '1', 'url': 'https://x/b.whl', 'sha256': sha(b'wheel-b'), 'bytes': 7}]}))
        return root

    def test_the_real_records_name_the_observation_charts_and_the_wheels(self):
        names = {e['name'] for e in self.entries}
        self.assertTrue({'rancher-2.8.3', 'ingress-nginx-4.10.0'} <= names)
        self.assertEqual(len([e for e in self.entries if e['filename'].endswith('.whl')]), 5)
        self.assertTrue(all(e['url'].startswith('https://') and ac.SHA.fullmatch(e['sha256']) for e in self.entries))

    def test_they_are_not_part_of_the_lock_manifest_so_selection_caches_are_unchanged(self):
        real = json.loads((KIT / 'upstream-lock.json').read_bytes())
        locked = {e['sha256'] for e in ac.expected_entries(real, ac.os_input_bytes(KIT))[0]}
        self.assertTrue(all(e['sha256'] not in locked for e in self.entries if e['filename'].endswith('.whl')))

    def test_populate_stores_once_then_reuses_and_materialize_writes_named_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.records(directory)
            first = ac.populate_reference_extras(self.client, BUCKET, ACCOUNT, KMS, ENV, fetch=lambda u: self.contents[u], root=root)
            self.assertEqual((first['reference_stored'], first['reference_reused'], first['reference_entries']), (5, 0, 5))
            again = ac.populate_reference_extras(self.client, BUCKET, ACCOUNT, KMS, ENV, fetch=lambda u: self.contents[u], root=root)
            self.assertEqual((again['reference_stored'], again['reference_reused']), (0, 5))
            out = Path(directory) / 'cache'
            self.assertEqual(ac.materialize_reference_extras(self.client, BUCKET, ACCOUNT, ENV, out, root=root), 5)
            self.assertEqual((out / (sha(b'wheel-a') + '.whl')).read_bytes(), b'wheel-a')
            self.assertEqual((out / (sha(b'rancher-chart') + '.tgz')).read_bytes(), b'rancher-chart')
            self.assertEqual((out / (sha(b'kubectl-bytes') + '.bin')).read_bytes(), b'kubectl-bytes')

    def test_a_wrong_download_is_refused_before_anything_is_written(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.records(directory)
            with self.assertRaises(ValueError):
                ac.populate_reference_extras(self.client, BUCKET, ACCOUNT, KMS, ENV, fetch=lambda u: b'tampered', root=root, sleep=lambda s: None)
            self.assertEqual(self.client.objects, {})

    def test_materialize_names_a_missing_artifact_and_refuses_a_changed_one(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.records(directory)
            with self.assertRaises(ValueError) as missing:
                ac.materialize_reference_extras(self.client, BUCKET, ACCOUNT, ENV, Path(directory) / 'c1', root=root)
            self.assertIn('artifact cache workflow', str(missing.exception))
            ac.populate_reference_extras(self.client, BUCKET, ACCOUNT, KMS, ENV, fetch=lambda u: self.contents[u], root=root)
            self.client.objects[ac.object_key(ENV, sha(b'wheel-b'))] = b'changed!'
            with self.assertRaises(ValueError):
                ac.materialize_reference_extras(self.client, BUCKET, ACCOUNT, ENV, Path(directory) / 'c2', root=root)


if __name__ == '__main__':
    unittest.main()
