import base64
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'tests'))
import public_entry_access as access
import review_preparation as rp
from test_public_entry_access import host_key, inventory

DOMAIN = 'sandboxkit.sandbox.example.org'
SCOPE = {'environment': rp.REF['id'], 'domain': DOMAIN, 'vpc_id': 'vpc-0123456789abcdef0', 'subnet_ids': ['subnet-00000000000000001', 'subnet-00000000000000002'],
         'shared_base': 'sandboxkit', 'public_zone_id': 'Z0EXAMPLE123456'}
from kit_environments import reference_identity
SUPPORT = access.support_host(inventory(), reference_identity()['id'])


class Production(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.bundle = Path(temp.name).resolve()  # a symlinked parent (macOS /var) is refused by the bound-file reader
        self.bundle.chmod(0o700)  # and so is a bound file or directory that is not private
        patcher = mock.patch.object(rp, 'BUNDLE', str(self.bundle) + '/'); patcher.start(); self.addCleanup(patcher.stop)
        self.pin = host_key('support')[1]
        self.fetched = []
        from rdi_public_config import rdi_public
        import kit_environments
        config = rdi_public(kit_environments.load())   # these reviews are of the RDI environment
        loader = mock.patch.object(kit_environments, 'load', return_value=config); loader.start(); self.addCleanup(loader.stop)

    def write_tfvars(self, inputs):
        raw = (json.dumps(inputs, sort_keys=True, indent=2) + '\n').encode()
        path = self.bundle / 'capacity.tfvars.json'
        path.write_bytes(raw)
        path.chmod(0o600)
        return path, hashlib.sha256(raw).hexdigest()

    def review(self, inputs, **stage):
        path, digest = self.write_tfvars(inputs)
        base = {'tfvars_path': str(path), 'tfvars_sha256': digest, 'approved': False, 'authorization_id': 'user-x',
                'bound_files': [{'path': str(path), 'sha256': digest, 'private': True}]}
        base.update(stage)
        return {'environment': rp.REF['id'], 'kit_revision': 'old', 'stages': {'capacity': base}}

    def fetch(self, name, target):
        self.fetched.append(name)
        if name == 'foundation-inventory.json':
            Path(target).write_text(json.dumps(inventory()))
        elif name == 'host-handoff.json':
            Path(target).write_text(json.dumps({'authenticated_host_fingerprints': {SUPPORT['support_id']: self.pin}}))
        elif name == 'main.kubeconfig':
            Path(target).write_text('retained kubeconfig')
        else:
            raise AssertionError(name)

    def scan(self, address):
        return ['%s ssh-ed25519 %s' % (address, host_key('support')[0])]

    def derive(self, review, action, **kwargs):
        tool = self.bundle / 'fixture-kubectl'
        tool.write_bytes(b'pinned kubectl')
        tool_hash = hashlib.sha256(tool.read_bytes()).hexdigest()
        bind_register = access.bind_register
        with mock.patch.object(rp, '_public_entry_context', return_value=dict(SCOPE)), \
                mock.patch.object(rp, 'stage_rebind', side_effect=lambda value, kit=rp.KIT: value), \
                mock.patch.object(rp, 'destroy_sources', return_value=[]), mock.patch.object(rp, 'refresh_nested'), \
                mock.patch.object(access, 'bind_register', side_effect=lambda stage, bundle, prefix, fetch: bind_register(
                    stage, bundle, prefix, fetch, tool=lambda: (tool, tool_hash, b''))):
            return rp.public_entry_production(review, action, str(self.bundle), 'rev', self.fetch, lambda: b'PRIVATE KEY', scan=self.scan, **kwargs)

    def inputs_of(self, review):
        stage = review['stages']['capacity']
        return json.loads(Path(stage['tfvars_path']).read_text())

    def prepared(self):
        return self.derive(self.review({'foundation': {'vpc_id': SCOPE['vpc_id']}}), 'prepare')

    def approved(self, review):
        review['stages']['capacity']['approved'] = True
        return review

    def test_prepare_binds_the_support_host_and_closes_the_entry(self):
        review = self.prepared()
        stage = review['stages']['capacity']
        self.assertEqual(self.fetched, ['foundation-inventory.json'])
        self.assertEqual(stage['public_entry_action'], 'prepare')
        self.assertEqual(stage['public_entry_scope'], {**SCOPE, **SUPPORT})
        self.assertEqual(self.inputs_of(review)['public_entry'], {'public_subnet_ids': SCOPE['subnet_ids'], 'publish_dns': False, 'smoke_source_cidr': None})
        self.assertEqual(self.inputs_of(review)['foundation'], {'vpc_id': SCOPE['vpc_id']})  # the deployed hosts stay in the plan
        self.assertIs(stage['approved'], False)
        self.assertNotIn('authorization_id', stage)
        self.assertEqual(stage['tfvars_sha256'], hashlib.sha256(Path(stage['tfvars_path']).read_bytes()).hexdigest())
        self.assertEqual(stage['bound_files'][0]['sha256'], stage['tfvars_sha256'])
        self.assertEqual(review['kit_revision'], 'rev')
        self.assertFalse(list(self.bundle.glob('.public-entry-*')))  # the retained copies are not left in the bundle

    def test_prepare_refuses_a_non_ordinary_review_and_missing_hosts(self):
        with self.assertRaisesRegex(ValueError, 'ordinary capacity review'):
            self.derive(self.review({'foundation': {'vpc_id': 'x'}}, public_entry_action='smoke-create'), 'prepare')
        with self.assertRaisesRegex(ValueError, 'deployed hosts'):
            self.derive(self.review({'foundation': None}), 'prepare')
        for environment, reason in (('hackathon-small', 'selects public access'), ('other', 'not declared')):     # declared without public access, and unknown
            with self.subTest(environment=environment), self.assertRaisesRegex(ValueError, reason):
                review = self.review({'foundation': {'vpc_id': 'x'}}); review['environment'] = environment
                self.derive(review, 'prepare')

    def test_publish_opens_dns_and_binds_a_key_and_a_pinned_host_key(self):
        review = self.derive(self.approved(self.prepared()), 'publish')
        stage = review['stages']['capacity']
        self.assertEqual(stage['public_entry_action'], 'publish')
        self.assertEqual(self.inputs_of(review)['public_entry']['publish_dns'], True)
        self.assertEqual(stage['public_entry_scope'], {**SCOPE, **SUPPORT})
        binding = stage['public_entry_ssh']
        rows = {row['path']: row for row in stage['bound_files']}
        for path in binding.values():
            self.assertIs(rows[path]['private'], True)
        self.assertEqual(Path(binding['key']).read_bytes(), b'PRIVATE KEY')
        self.assertEqual(Path(binding['known_hosts']).read_text(), '%s ssh-ed25519 %s\n' % (SUPPORT['support_id'], host_key('support')[0]))
        self.assertIn('host-handoff.json', self.fetched)
        self.assertIn('main.kubeconfig', self.fetched)
        self.assertEqual(Path(stage['public_entry_register']['kubeconfig']).read_text(), 'retained kubeconfig')
        self.assertIs(stage['approved'], False)

    def test_publish_refuses_an_unapproved_or_wrong_phase_review(self):
        with self.assertRaisesRegex(ValueError, 'approved prepare review'):
            self.derive(self.prepared(), 'publish')
        with self.assertRaisesRegex(ValueError, 'approved publish review'):
            self.derive(self.approved(self.prepared()), 'unpublish')

    def test_publish_refuses_inputs_that_differ_from_the_reviewed_prepare(self):
        review = self.approved(self.prepared())
        inputs = self.inputs_of(review)
        inputs['public_entry']['publish_dns'] = True
        path, digest = self.write_tfvars(inputs)
        review['stages']['capacity'].update(tfvars_sha256=digest)
        with self.assertRaisesRegex(ValueError, 'differs from the reviewed prepare'):
            self.derive(review, 'publish')

    def test_publish_refuses_a_host_key_that_is_not_the_authenticated_one(self):
        approved = self.approved(self.prepared())
        self.pin = host_key('someone else')[1]
        with self.assertRaisesRegex(ValueError, 'does not match'):
            self.derive(approved, 'publish')

    def test_unpublish_closes_dns_and_drops_the_ssh_materials(self):
        published = self.approved(self.derive(self.approved(self.prepared()), 'publish'))
        review = self.derive(published, 'unpublish')
        stage = review['stages']['capacity']
        self.assertEqual(stage['public_entry_action'], 'unpublish')
        self.assertEqual(self.inputs_of(review)['public_entry']['publish_dns'], False)
        self.assertNotIn('public_entry_ssh', stage)
        self.assertNotIn('public_entry_register', stage)
        self.assertFalse([row for row in stage['bound_files'] if row['path'].endswith((access.KEY_NAME, access.KNOWN_HOSTS_NAME))])
        self.assertIs(stage['approved'], False)

    def test_close_rebuilds_a_review_from_the_retained_capacity_inputs(self):
        review = self.derive(self.review({'foundation': {'vpc_id': SCOPE['vpc_id']}}), 'close')
        self.assertEqual(review['stages']['capacity']['public_entry_action'], 'unpublish')
        self.assertFalse(self.inputs_of(review)['public_entry']['publish_dns'])
        self.assertEqual(review['stages']['capacity']['public_entry_scope'], {**SCOPE, **SUPPORT})


class WildcardExpected(unittest.TestCase):
    def test_a_deployed_environment_may_hold_its_wildcard_but_never_the_two_names(self):
        domain = 'example.test'
        wildcard = {'ResourceRecordSets': [{'Name': '\\052.%s.' % domain}]}
        self.assertTrue(rp._public_entry_dns_conflicts(wildcard, domain))
        self.assertFalse(rp._public_entry_dns_conflicts(wildcard, domain, wildcard_expected=True))
        for label in ('register', 'iam'):
            with self.subTest(label=label):
                self.assertTrue(rp._public_entry_dns_conflicts({'ResourceRecordSets': [{'Name': '%s.%s.' % (label, domain)}]}, domain, wildcard_expected=True))


if __name__ == '__main__':
    unittest.main()
