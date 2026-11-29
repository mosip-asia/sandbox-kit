"""The pinned kubectl reaches the cluster handoff.

Regression for run 44995299167 (sandboxkit): after the CSI fix the Observation review built, then failed at `handoff` with
FileNotFoundError for `work/observation/tools/kubectl`. `cluster_handoff` verifies the pinned kubectl in the review directory and runs
it against the live cluster to read the cluster identities. The operator-era `Builders.build` placed it in `upload`; the chain runner
builds the stage and goes straight to the handoff, so nothing placed it, and the runner tests (which fake the builders) never saw it.

These tests use the real `observation_review` and `rancher_review` builders and the real `cluster_handoff`."""
import hashlib
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import hosts_review_runner
import kit_machines as km
import reference_chain_builders as rcb
import reference_template as rt
import review_preparation as rp
from test_reference_cache_fill import ENV
from test_reference_review_builders_with_cache import Fixture, HTTP, NOW

KUBECTL = b'#!/bin/sh\n# pinned kubectl stand-in\n'
SHA = hashlib.sha256(KUBECTL).hexdigest()


def builders_with(kubectl_file, sha):
    """A real `Builders` whose only stubbed method is the pinned-kubectl lookup (it downloads in production)."""
    builders = object.__new__(rcb.Builders)
    builders.kubectl = lambda: (Path(kubectl_file), sha, b'digest')
    return builders


def fetch_for(run):
    def fetch(name, target):
        if name.endswith('.kubeconfig'):
            Path(target).write_text('apiVersion: v1\nclusters:\n- cluster:\n    server: https://10.0.9.9:6443\n')
        elif name.endswith('postgres.password'):
            Path(target).write_text('A' * 32 + '\n')
        else:
            raise ValueError('unexpected handoff object')
    return fetch


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.kubectl = self.root / 'kubectl-download'
        self.kubectl.write_bytes(KUBECTL)
        self.lock, self.records, self.cache, self.compiled = Fixture.build(self.root)

    def review_dir(self, stage):
        if stage == 'observation':
            review, files = rt.observation_review(ENV, km.contract_configuration(ENV), self.compiled, self.lock, self.records, self.cache,
                                                  b'{"o": 1}', SHA, b'digest', HTTP, 'f' * 64, 'abc', NOW)
        else:
            review, files = rt.rancher_review(ENV, self.cache, b'{}', b'{}', b'key', b'crt', SHA, b'digest', HTTP, 'f' * 64, 'abc', NOW)
        directory = self.root / ('review-' + stage)
        rt.write_review(review, files, directory)
        return directory

    def handoff(self, directory, seen=None):
        stage = json.loads((directory / 'stage.json').read_text())
        def uid(tool, kubeconfig):
            if seen is not None:
                seen.append((Path(tool).name, Path(kubeconfig).name))
            return 'live-uid'
        return rp.cluster_handoff(stage, directory, '1x1', fetch_for, uid, now=NOW)


class RealHandoff(Case):
    def test_without_the_placement_the_real_handoff_fails_exactly_as_the_live_run_did(self):
        for stage in ('observation', 'rancher'):
            with self.subTest(stage):
                directory = self.review_dir(stage)
                self.assertFalse((directory / 'tools/kubectl').exists())               # the builder writes only the digest file
                with self.assertRaises(FileNotFoundError) as caught:
                    self.handoff(directory)
                self.assertTrue(str(caught.exception).rstrip("'").endswith('tools/kubectl'))

    def test_with_the_placement_the_real_handoff_completes_for_observation_and_rancher(self):
        for stage in ('observation', 'rancher'):
            with self.subTest(stage):
                directory = self.review_dir(stage)
                self.assertTrue(builders_with(self.kubectl, SHA).place_kubectl(directory))
                seen = []
                rebound = self.handoff(directory, seen)
                self.assertIn('observation' if stage == 'observation' else 'rancher', rebound['stages'])
                self.assertEqual({name for name, _ in seen}, {'kubectl'})               # the placed binary is what reads the live clusters
                self.assertEqual({kube for _, kube in seen}, {'main.kubeconfig', 'observ.kubeconfig'})

    def test_a_binary_changed_after_it_was_placed_is_refused_by_the_real_handoff(self):
        directory = self.review_dir('observation')
        builders_with(self.kubectl, SHA).place_kubectl(directory)
        (directory / 'tools/kubectl').write_bytes(KUBECTL + b'tampered')
        with self.assertRaisesRegex(ValueError, 'Reviewed kubectl differs'):
            self.handoff(directory)


class Placement(Case):
    def test_a_download_whose_digest_differs_from_the_bound_one_is_refused_before_anything_is_placed(self):
        directory = self.review_dir('observation')
        with self.assertRaisesRegex(ValueError, 'differs from the digest the review binds'):
            builders_with(self.kubectl, 'e' * 64).place_kubectl(directory)
        self.assertFalse((directory / 'tools/kubectl').exists())

    def test_the_placed_file_is_owner_only_and_nothing_else_in_the_review_changes(self):
        directory = self.review_dir('observation')
        before = {p.relative_to(directory).as_posix(): p.read_bytes() for p in directory.rglob('*') if p.is_file()}
        builders_with(self.kubectl, SHA).place_kubectl(directory)
        after = {p.relative_to(directory).as_posix(): p.read_bytes() for p in directory.rglob('*') if p.is_file()}
        self.assertEqual(set(after) - set(before), {'tools/kubectl'})
        self.assertEqual({k: v for k, v in after.items() if k != 'tools/kubectl'}, before)
        self.assertEqual((directory / 'tools/kubectl').stat().st_mode & 0o777, 0o600)

    def test_a_review_that_binds_no_kubectl_places_nothing(self):
        directory = self.root / 'plain'
        directory.mkdir()
        (directory / 'stage.json').write_text(json.dumps({'stages': {'capacity': {'bound_files': [{'path': rt.BUNDLE + 'inventory.json', 'sha256': 'a' * 64}]}}}))
        self.assertFalse(builders_with(self.kubectl, SHA).place_kubectl(directory))
        self.assertFalse((directory / 'tools').exists())

    def test_the_sealed_bundle_the_chain_retains_carries_the_binary_the_apply_stage_needs(self):
        directory = self.review_dir('observation')
        builders_with(self.kubectl, SHA).place_kubectl(directory)
        sealed = hosts_review_runner.archive(directory)
        import io
        with tarfile.open(fileobj=io.BytesIO(sealed)) as archive:
            names = archive.getnames()
        self.assertIn('tools/kubectl', [n.lstrip('./') for n in names])

    def test_the_operator_upload_uses_the_same_placement(self):
        source = (KIT / 'scripts/operations/reference_chain_builders.py').read_text()
        upload = source[source.index('def s3_upload'):source.index('destination = ')]
        self.assertIn('self.place_kubectl(directory)', upload)


if __name__ == '__main__':
    unittest.main()
