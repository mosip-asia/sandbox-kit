"""The generated reference platform review has the same bound files and bootstrap sections as the retained one."""
import datetime
import json
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import compile_reference_inputs as cri
import kit_machines as km
import kit_environments as ke

REFERENCE = ke.reference()['id']
import reference_credentials as rc
import reference_template as rt

RETAINED = KIT / 'private/2026-10-24-convergence/platform-plan/stage.json'
CREDENTIALS = KIT / 'private/production-inputs/credentials'
CACHE = KIT / 'private/upstream-artifacts'
ORPHANS = {'derived-iam-contract.json', 'derived-schema-contracts.json', 'external-build.log', 'prerequisite-build.log', 'renderer-configuration.json'}


class Services(unittest.TestCase):
    def test_service_file_has_the_freshness_check_and_one_service_per_database(self):
        text = rt.postgres_services(['mosip_audit', 'mosip_kernel']).decode()
        for section in ('[kit_freshness]', '[kit_mosip_audit]', '[kit_mosip_kernel]'):
            self.assertIn(section, text)
        self.assertIn('dbname=postgres', text)
        self.assertIn('host=' + rt.rsi.PLACEHOLDER_IP, text)
        self.assertIn('port=5433', text)
        self.assertEqual(text.count('['), 3)

    def test_the_handoff_placeholder_must_match_the_compiled_cluster_id(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / 'kit-configuration.json').write_text(json.dumps({'cluster_id': 'c-aaaaa'}))
            rt.check_cluster_placeholder(folder, b'{"cluster_id": "c-aaaaa"}')
            for handoff in (b'{"cluster_id": "c-m-fixture"}', b'{}'):
                with self.assertRaisesRegex(ValueError, 'compile with --cluster-id'):
                    rt.check_cluster_placeholder(folder, handoff)
            (Path(folder) / 'kit-configuration.json').write_text(json.dumps({'cluster_id': None}))
            with self.assertRaises(ValueError):
                rt.check_cluster_placeholder(folder, b'{"cluster_id": "c-aaaaa"}')

    def test_the_masterdata_contract_is_repointed_at_the_bound_schema_packet_with_a_valid_self_hash(self):
        from reference_masterdata import canonical
        contract = {'schema_version': 1, 'version': 'old', 'source': {'schema_packet_sha256': 'f' * 64, 'consumer_digest': 'keep'}, 'tables': {'a': 1}}
        schema = json.dumps({'lock_sha256': 'x', 'contracts': {'mosip_master': {}}}).encode()
        made = json.loads(rt.rebind_masterdata_contract(json.dumps(contract).encode(), schema))
        self.assertEqual(made['source']['schema_packet_sha256'], rt.digest(schema))
        self.assertEqual((made['source']['consumer_digest'], made['tables']), ('keep', {'a': 1}))
        self.assertEqual(made['version'], rt.hashlib.sha256(canonical({k: v for k, v in made.items() if k != 'version'})).hexdigest())
        with self.assertRaisesRegex(ValueError, 'lacks the fields'):
            rt.rebind_masterdata_contract(json.dumps({'source': {}}).encode(), schema)
        with self.assertRaisesRegex(ValueError, 'lacks the fields'):
            rt.rebind_masterdata_contract(json.dumps(contract).encode(), json.dumps({'contracts': {}}).encode())

    def test_each_cluster_has_its_own_placeholder_address(self):
        # Equal placeholders would let cluster-handoff map both clusters to the first host's address.
        self.assertNotEqual(rt.rsi.placeholder('main'), rt.rsi.placeholder('observ'))
        self.assertEqual(rt.rsi.placeholder('main'), rt.rsi.PLACEHOLDER_IP)

    def test_the_http_record_is_the_repository_record_and_names_five_wheels(self):
        record = (KIT / 'terraform/upstream/rancher-http-artifacts.json').read_bytes()
        self.assertEqual(rt.digest(record), 'd2a03ba064afb4fa2446a1e885402b0ca5ceb5645d23a592674f55727ce4ecf5')
        self.assertEqual(len(json.loads(record)['wheels']), 5)





WORKLOAD_CONTRACT = json.dumps({'schema_version': 1, 'version': 'fixture', 'cluster': 'main', 'cluster_uid': 'REPLACE-WITH-LIVE-CLUSTER-UID',
                                'resources': [{'kind': 'Deployment', 'namespace': 'x', 'name': 'y', 'replicas': 1, 'images': ['r/i@sha256:' + '0' * 64]}]}).encode()
OBSERVATION_WORKLOAD_CONTRACT = json.dumps({'schema_version': 1, 'version': 'obs-fixture', 'cluster': 'observ', 'cluster_uid': 'REPLACE-WITH-LIVE-CLUSTER-UID',
                                            'resources': [{'kind': 'Deployment', 'namespace': 'cattle-system', 'name': 'rancher', 'replicas': 1, 'images': ['r/i@sha256:' + '1' * 64]}]}).encode()
RETAINED_MOSIP = KIT / 'private/2026-10-24-convergence/mosip-plan/stage.json'
MOSIP_ORPHANS = {'masterdata-window.json', 'mosip-build.log', 'renderer-configuration.json', 'resident-backend-review.json',
                 'resident-oidc-input-review.json', 'http/record.json'}





RETAINED_OBSERVATION = KIT / 'private/2026-10-23-integrated-apps/observation-plan/stage.json'





RETAINED_RANCHER = KIT / 'private/2026-10-23-integrated-apps/rancher-deploy/stage.json'
PRODUCTION = KIT / 'private/production-inputs'





def fixture_lock(directory):
    """A lock naming three artifacts (one OS package, one tarball, one tree file), each present in `directory` by content."""
    contents = {'os/a.deb': b'package', 'csi.tgz': b'chart', 'rke2/install.sh': b'#!/bin/sh\n'}
    hashes = {name: rt.digest(raw) for name, raw in contents.items()}
    directory = Path(directory)
    (directory / (hashes['os/a.deb'] + '.deb')).write_bytes(contents['os/a.deb'])
    (directory / (hashes['csi.tgz'] + '.tgz')).write_bytes(contents['csi.tgz'])
    (directory / 'rke2').mkdir()
    (directory / 'rke2/install.sh').write_bytes(contents['rke2/install.sh'])
    return {'foundation_test': {'artifact_hashes': hashes}}


TLS = {'tls/main.crt': b'CERT-main', 'tls/main.key': b'-----BEGIN PRIVATE KEY-----\nm\n', 'tls/observ.crt': b'CERT-obs', 'tls/observ.key': b'-----BEGIN PRIVATE KEY-----\no\n'}
SSH = b'-----BEGIN OPENSSH PRIVATE KEY-----\nk\n-----END OPENSSH PRIVATE KEY-----\n'
DOMAIN = 'sandboxkit.sandbox.fixture.invalid'


class HostsReview(unittest.TestCase):
    NOW = datetime.datetime(2026, 11, 15, tzinfo=datetime.timezone.utc)

    def build(self, folder, **changes):
        lock = fixture_lock(folder)
        arguments = dict(environment=REFERENCE, ssh_key=SSH, tls=TLS, vpc_id='vpc-0123456789abcdef0', public_hosts=['api.' + DOMAIN],
                         domain=DOMAIN, lock=lock, search_directories=[folder], revision='abc', now=self.NOW)
        arguments.update(changes)
        return rt.hosts_review(**arguments)

    def test_artifacts_are_exactly_the_locked_ones_resolved_by_hash_and_marked_public(self):
        with tempfile.TemporaryDirectory() as folder:
            review, files = self.build(folder)
        stage = review['stages']['hosts']
        rows = {r['path'][len(rt.BUNDLE):]: r for r in stage['bound_files']}
        self.assertEqual({n for n in rows if n.startswith('artifacts/')}, {'artifacts/os/a.deb', 'artifacts/csi.tgz', 'artifacts/rke2/install.sh'})
        self.assertTrue(all(not rows[n]['private'] for n in rows if n.startswith('artifacts/')))
        self.assertTrue(all(rows[n]['private'] for n in ('ssh-key', 'host-review.json', 'inventory.json', 'materials/tls/main.key')))
        self.assertEqual((stage['approved'], stage['capacity_apply_allowed']), (False, False))
        host_review = json.loads(files['host-review.json'])
        self.assertEqual((host_review['scope'], host_review['phase'], host_review['approved']), (rt.ke.reference_identity()['id'] + '-reference-host-bootstrap', 'deploy', False))
        self.assertEqual(set(host_review['material_hashes']), set(rt.HOST_TLS))
        self.assertEqual(host_review['main_public_hosts'], ['api.' + DOMAIN])

    def test_a_file_that_does_not_match_the_lock_is_never_accepted(self):
        with tempfile.TemporaryDirectory() as folder:
            lock = fixture_lock(folder)
            (Path(folder) / 'rke2/install.sh').write_bytes(b'tampered')
            with self.assertRaisesRegex(ValueError, 'No verified file'):
                rt.hosts_review(REFERENCE, SSH, TLS, 'vpc-0123456789abcdef0', ['api.' + DOMAIN], DOMAIN, lock, [folder], 'abc', self.NOW)

    def test_refuses_wrong_inputs(self):
        for label, change in {'missing certificate': dict(tls={k: v for k, v in TLS.items() if k != 'tls/observ.crt'}),
                              'swapped key and certificate': dict(tls=dict(TLS, **{'tls/main.crt': TLS['tls/main.key']})),
                              'public ssh key': dict(ssh_key=b'ssh-ed25519 AAAA'), 'bad vpc': dict(vpc_id='vpc-1'),
                              'foreign host': dict(public_hosts=['api.other.example.org']), 'no hosts': dict(public_hosts=[])}.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as folder, self.assertRaises(ValueError):
                self.build(folder, **change)

    def test_goes_through_the_real_hosts_prepare_for_the_reference_inventory(self):
        import review_preparation as rp
        sys.path.insert(0, str(KIT / 'tests'))  # that fixture module imports its sibling by name
        from test_reference_transport import with_disks
        inventory = with_disks
        with tempfile.TemporaryDirectory() as folder:
            review, files = self.build(folder)
            bundle = Path(folder) / 'bundle'
            for relative, source in files.items():
                target = bundle / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(source.read_bytes() if isinstance(source, Path) else source)
            fetch = lambda name, target: Path(target).write_text(json.dumps(inventory()))
            prepared = rp.hosts_prepare(review, bundle, fetch, self.NOW)
            host_review = json.loads((bundle / 'host-review.json').read_bytes())
            self.assertEqual(host_review['scope'], rt.ke.reference_identity()['id'] + '-reference-host-bootstrap')
            self.assertEqual(len(host_review['initialize_volume_ids']), 4)
            self.assertEqual(prepared['stages']['hosts']['host_bootstrap']['review']['sha256'], rp.digest((bundle / 'host-review.json').read_bytes()))
            self.assertTrue(any(r['path'].startswith(rp.SOURCE + 'scripts/operations/reference_transport.py') for r in prepared['stages']['hosts']['bound_files']))


RETAINED_HOSTS = KIT / 'private/2026-10-22-live-deployment/host-bundle/stage.json'




if __name__ == '__main__':
    unittest.main()
