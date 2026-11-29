"""The runner stages every locked schema source repository, not only the two the masterdata loader needs.

Regression for run 45058362768 (sandboxkit): `platform_review` failed at the compile's schema-contract step with "One retained Git repository
required per source pin". The runner's `_stage_git` called `prepare_reference_masterdata_sources.prepare`, which fetches the two repositories the
masterdata loader reads; `build_reference_schema_contracts.derive` needs one retained repository per schema source pin (twelve distinct commits).
The operator's checkout held them all in `private/locked-source-git`, so the earlier operator-run builds never saw the gap.

REAL: reference_schema_sources.acquire (its git calls are replaced by a recorder), build_reference_schema_contracts.derive and, where the
operator's locked repositories exist, the real schema derivation over them. SIMULATED: the network fetch (a recorder, or a copy from the operator's
repositories) and, in the portable tests, the commit objects (synthetic bodies whose SHA-1 is the pinned id). Not proven: the live fetches from
GitHub."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import build_reference_schema_contracts as schema
import reference_review_runner as rrr
import reference_schema_sources as rss


def commit_of(body):
    return hashlib.sha1(b'commit ' + str(len(body)).encode() + b'\0' + body).hexdigest()


BODIES = {name: ('tree ' + '0' * 40 + '\nauthor ' + name + '\n').encode() for name in 'abc'}
COMMITS = {name: commit_of(body) for name, body in BODIES.items()}
BY_COMMIT = {COMMITS[name]: BODIES[name] for name in BODIES}


def lock(rows=None):
    rows = rows or [('schema:one', 'a', 'x'), ('schema:two', 'b', 'y'), ('schema:three', 'b', 'y'), ('masterdata-loader', 'c', 'z')]
    return {'resolved_config_data_sources': [
        {'purpose': purpose, 'status': 'resolved', 'commit': COMMITS[name], 'repository': 'https://github.com/mosip/%s.git' % repo}
        for purpose, name, repo in rows]}


class Recorder:
    def __init__(self):
        self.calls = []

    def run(self, argv, **kw):
        self.calls.append((argv, kw))
        if argv[1] == 'init':
            Path(argv[-1]).mkdir(parents=True)

    def check_output(self, argv, **kw):
        commit = argv[-1]
        return BY_COMMIT[commit]


class Portable(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cache = Path(self.tmp.name) / 'git-cache'
        self.git = Recorder()

    def acquire(self, document=None):
        return rss.acquire(document or lock(), self.cache, run=self.git.run, check_output=self.git.check_output)

    def test_one_repository_is_fetched_per_distinct_schema_commit_and_the_loaders_commit_is_not_this_modules_job(self):
        fetched = self.acquire()
        self.assertEqual(sorted(fetched), sorted([COMMITS['a'], COMMITS['b']]))                 # two schema commits (three databases, one shared)
        self.assertEqual(sorted(p.name for p in self.cache.iterdir()), sorted('schema-source-' + c + '.git' for c in fetched))

    def test_each_fetch_names_exactly_the_pinned_commit_and_repository_with_the_hardened_options(self):
        self.acquire()
        fetches = [(argv, kw) for argv, kw in self.git.calls if 'fetch' in argv]
        self.assertEqual(len(fetches), 2)
        for argv, kw in fetches:
            self.assertEqual(argv[:5], ['git', '-c', 'credential.helper=', '-c', 'http.followRedirects=false'])
            self.assertIn('--depth=1', argv)
            self.assertIn('--no-tags', argv)
            self.assertIn(argv[-1], BY_COMMIT)                                                  # exactly a full pinned commit id
            self.assertRegex(argv[-2], r'^https://github\.com/mosip/[xy]\.git$')
            self.assertEqual(kw['timeout'], rss.FETCH_TIMEOUT)

    def test_an_existing_repository_is_reused_and_nothing_is_fetched(self):
        self.acquire()
        self.git.calls.clear()
        self.assertEqual(self.acquire(), [])
        self.assertFalse([1 for argv, _ in self.git.calls if 'fetch' in argv or 'init' in argv])

    def test_a_repository_named_by_another_prefix_is_found_by_its_commit_like_the_operators_cache(self):
        self.cache.mkdir()
        (self.cache / ('014db0b9d25eec5b-' + COMMITS['a'] + '.git')).mkdir()
        fetched = self.acquire(lock([('schema:one', 'a', 'x')]))
        self.assertEqual(fetched, [])

    def test_two_repositories_for_one_commit_are_refused(self):
        self.cache.mkdir()
        for prefix in ('p1-', 'p2-'):
            (self.cache / (prefix + COMMITS['a'] + '.git')).mkdir()
        with self.assertRaisesRegex(ValueError, 'Exactly one retained source cache per commit'):
            self.acquire(lock([('schema:one', 'a', 'x')]))

    def test_a_commit_object_that_does_not_hash_to_the_pinned_id_is_refused(self):
        self.git.check_output = lambda argv, **kw: b'tree ' + b'1' * 40 + b'\n'
        with self.assertRaisesRegex(ValueError, 'Source commit bytes changed'):
            self.acquire(lock([('schema:one', 'a', 'x')]))

    def test_an_unreviewed_source_is_refused_before_any_git_call(self):
        bad = lock()
        cases = {'not github': dict(repository='https://example.org/mosip/x.git'), 'other owner': dict(repository='https://github.com/other/x.git'),
                 'unresolved': dict(status='pending'), 'short commit': dict(commit='abc123'), 'http': dict(repository='http://github.com/mosip/x.git')}
        for label, change in cases.items():
            with self.subTest(label):
                document = json.loads(json.dumps(bad))
                document['resolved_config_data_sources'][0].update(change)
                with self.assertRaisesRegex(ValueError, 'Exact reviewed public source commit required'):
                    self.acquire(document)
                self.assertEqual(self.git.calls, [])

    def test_a_failed_fetch_stops_and_is_not_mistaken_for_a_retained_repository(self):
        def failing(argv, **kw):
            if 'fetch' in argv:
                raise RuntimeError('network')
            return self.git.run(argv, **kw)
        with self.assertRaises(RuntimeError):
            rss.acquire(lock(), self.cache, run=failing, check_output=self.git.check_output)


class Wiring(unittest.TestCase):
    def test_the_runners_staging_fetches_the_masterdata_repositories_and_then_the_rest_of_the_schema_sources(self):
        order = []
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch('prepare_reference_masterdata_sources.prepare', lambda *a, **k: order.append(('prepare', a[1].name, k.get('acquire')))), \
                mock.patch.object(rss, 'acquire', lambda lock_, cache: order.append(('schema', Path(cache).name, sorted(lock_)))):
            result = rrr._stage_git(Path(directory) / 'git')
        self.assertEqual(result.name, 'git-cache')
        self.assertEqual([step[0] for step in order], ['prepare', 'schema'])
        self.assertEqual(order[0][2], True)
        self.assertEqual({step[1] for step in order}, {'git-cache'})                           # the same cache feeds the compile


PRIVATE = KIT / 'private/locked-source-git'


@unittest.skipUnless(PRIVATE.is_dir(), 'needs the locked source repositories of the operator checkout')
class RealDerivation(unittest.TestCase):
    """The failure and the repair over the real locked repositories and the real schema derivation."""
    def setUp(self):
        self.lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cache = Path(self.tmp.name) / 'git-cache'
        self.cache.mkdir()
        two = {r['commit'] for r in self.lock['resolved_config_data_sources'] if r['purpose'] in ('masterdata-loader', 'schema:mosip_master')}
        for repo in PRIVATE.iterdir():                                                    # what `prepare` leaves on the runner
            if any(commit in repo.name for commit in two):
                shutil.copytree(repo, self.cache / repo.name)

    def fake_fetch(self, argv, **kw):
        if argv[1] == 'init':                                                             # the fetch is replaced by a copy of the pinned repository
            name = Path(argv[-1]).name.replace('schema-source-', '')
            shutil.copytree(next(PRIVATE.glob('*-' + name)), argv[-1])

    def test_the_cache_prepare_leaves_is_refused_by_the_real_schema_derivation_exactly_as_the_live_run_was(self):
        self.assertEqual(len(list(self.cache.iterdir())), 2)
        with self.assertRaisesRegex(ValueError, 'One retained Git repository required per source pin'):
            schema.derive(self.lock, self.cache)

    def test_after_the_schema_sources_are_acquired_all_fifteen_databases_derive(self):
        fetched = rss.acquire(self.lock, self.cache, run=self.fake_fetch)
        self.assertEqual(len(fetched), 11)
        self.assertEqual(len(schema.derive(self.lock, self.cache)), 15)


if __name__ == '__main__':
    unittest.main()
