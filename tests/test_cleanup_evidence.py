"""Ownership and plan-fact evidence for the proposed expired-authorization cleanup, on realistic resources."""
import copy
import datetime as dt
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cleanup_fixtures as fx
import cleanup_evidence as ce
import kit_environments as ke

REVISION = 'd' * 40
PLAN_SHA = 'c' * 64


class TagModelTests(unittest.TestCase):
    def setUp(self):
        self.cfg = fx.config()
        self.env = fx.environment(self.cfg)
        self.ctx = ce.context(self.cfg, self.env)

    def cls(self, tags):
        return ce.tag_class(tags, self.ctx)

    def test_an_environment_resource_carries_kitsharedbase_and_is_still_owned(self):
        tags = fx.contract_tags(self.cfg, self.env)
        self.assertEqual(tags['KitSharedBase'], self.cfg['shared_base']['id'])
        self.assertEqual(self.cls(tags), 'owned')

    def test_shared_foreign_and_unproven_resources_are_never_owned(self):
        base = self.cfg['shared_base']['id']
        cases = {
            'wireguard host': (fx.shared_tags(self.cfg), 'shared'),
            'base id only': ({'KitSharedBase': base}, 'shared'),
            'another environment on the same base': ({'KitEnvironment': 'someone-else', 'KitSharedBase': base}, 'shared'),
            'this environment but a shared role': (fx.contract_tags(self.cfg, self.env, KitRole='wireguard'), 'shared'),
            'this environment but shared owner': (fx.contract_tags(self.cfg, self.env, KitOwner='shared-base'), 'shared'),
            'this environment but the shared label': (fx.contract_tags(self.cfg, self.env, **{'sandbox-kit-environment': 'shared-sandbox-kit'}), 'shared'),
            'another shared base id': (fx.contract_tags(self.cfg, self.env, KitSharedBase='other-base'), 'foreign'),
            'another manager': (fx.contract_tags(self.cfg, self.env, ManagedBy='terraform-cloud'), 'foreign'),
            'another environment label': (fx.contract_tags(self.cfg, self.env, **{'sandbox-kit-environment': 'x-sandbox-kit'}), 'foreign'),
            'no tags': ({}, 'foreign'),
            'untagged by us': ({'Name': 'something'}, 'foreign'),
        }
        for name, (tags, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.cls(tags), expected)


class FactsTests(unittest.TestCase):
    def setUp(self):
        self.cfg = fx.config()
        self.env = fx.environment(self.cfg)
        self.changes = fx.machines_changes(self.cfg, self.env)

    def build(self, changes=None, **review_over):
        plan = fx.plan_bytes(self.changes if changes is None else changes)
        review = fx.review_bytes(plan, PLAN_SHA, REVISION, **review_over)
        return review, plan, ce.sha256(review)

    def extract(self, review, plan, review_sha, **over):
        args = dict(review_sha256=review_sha, plan_sha256=PLAN_SHA, revision=REVISION)
        args.update(over)
        return ce.extract_facts(review, plan, args['review_sha256'], args['plan_sha256'], args['revision'])

    def test_the_facts_are_read_from_the_exact_bound_plan_and_carry_real_resource_identity(self):
        review, plan, sha = self.build()
        result = self.extract(review, plan, sha)
        kinds = [f['type'] for f in result['facts']]
        self.assertEqual(kinds, ['aws_instance', 'aws_ebs_volume', 'aws_volume_attachment', 'aws_key_pair', 'aws_security_group',
                                 'aws_route53_record', 'aws_route53_record', 'helm_release'])
        attachment = result['facts'][2]
        self.assertEqual((attachment['volume_id'], attachment['instance_id']), ('vol-0data', 'i-0control'))
        self.assertEqual(result['facts'][5]['zone_id'], fx.ZONE)

    def test_every_digest_in_the_chain_must_match(self):
        review, plan, sha = self.build()
        for label, args in (('review bytes', (review + b' ', plan, sha)), ('plan bytes', (review, plan + b' ', sha)),
                            ('approved review digest', (review, plan, '1' * 64))):
            with self.subTest(label), self.assertRaises(ce.EvidenceRefused):
                self.extract(*args)
        with self.assertRaises(ce.EvidenceRefused):
            self.extract(review, plan, sha, plan_sha256='2' * 64)           # review names another saved plan
        with self.assertRaises(ce.EvidenceRefused):
            self.extract(review, plan, sha, revision='e' * 40)              # review built at another commit

    def test_a_swapped_plan_json_is_refused_even_if_it_is_itself_destroy_only(self):
        review, plan, sha = self.build()
        other = fx.plan_bytes(self.changes[:1])
        with self.assertRaises(ce.EvidenceRefused):
            self.extract(review, other, sha)

    def test_anything_but_a_pure_delete_is_refused(self):
        for actions in (['create'], ['update'], ['delete', 'create'], ['create', 'delete'], ['no-op'], ['read']):
            changes = copy.deepcopy(self.changes)
            changes[0]['change']['actions'] = actions
            review, plan, sha = self.build(changes)
            with self.subTest(actions=actions), self.assertRaises(ce.EvidenceRefused):
                self.extract(review, plan, sha)

    def test_data_sources_are_ignored_and_an_empty_or_malformed_plan_is_refused(self):
        changes = self.changes + [fx.change('data.aws_vpc.x', 'aws_vpc', {'id': 'vpc-1'}, actions=['read'], mode='data')]
        review, plan, sha = self.build(changes)
        self.assertEqual(len(self.extract(review, plan, sha)['facts']), len(self.changes))
        for bad in ([], None):
            review, plan, sha = self.build(bad if bad is not None else [])
            with self.subTest(bad=bad), self.assertRaises(ce.EvidenceRefused):
                self.extract(review, plan, sha)
        plan = json.dumps({'resource_changes': self.changes}).encode()          # no format_version
        review = fx.review_bytes(plan, PLAN_SHA, REVISION)
        with self.assertRaises(ce.EvidenceRefused):
            ce.extract_facts(review, plan, ce.sha256(review), PLAN_SHA, REVISION)


class OwnershipTests(unittest.TestCase):
    def setUp(self):
        self.cfg = fx.config()
        self.env = fx.environment(self.cfg)
        self.ctx = ce.context(self.cfg, self.env)

    def facts(self, changes=None):
        plan = fx.plan_bytes(changes or fx.machines_changes(self.cfg, self.env))
        review = fx.review_bytes(plan, PLAN_SHA, REVISION)
        return ce.extract_facts(review, plan, ce.sha256(review), PLAN_SHA, REVISION)['facts']

    def snapshot(self, **kw):
        return ce.observe(self.env, self.cfg, fx.fake_aws(self.cfg, self.env, **kw), fx.NOW)

    def refused(self, facts, snapshot=None, reason=None):
        with self.assertRaises(ce.EvidenceRefused) as caught:
            ce.verify_facts(facts, self.ctx, snapshot or self.snapshot())
        if reason:
            self.assertEqual(str(caught.exception), reason)

    def test_the_real_machines_plan_is_accepted_dns_key_pair_attachment_and_volumes_included(self):
        self.assertTrue(ce.verify_facts(self.facts(), self.ctx, self.snapshot()))

    def test_the_live_snapshot_is_read_by_tag_and_name_and_never_includes_other_key_pairs_or_shared_dns(self):
        snap = self.snapshot()
        self.assertEqual(sorted(snap['ids']), sorted(['i-0control', 'vol-0data', 'sg-0foundation', ke.foundation_key_name(self.env)]))
        self.assertEqual(snap['dns'], sorted([self.ctx['domain'] + ' A', '*.' + self.ctx['domain'] + ' A']))

    def mutate(self, index, **fields):
        changes = fx.machines_changes(self.cfg, self.env)
        changes[index]['change']['before'].update(fields)
        return self.facts(changes)

    def test_a_shared_or_foreign_instance_volume_or_group_is_refused_by_its_plan_tags(self):
        for index in (0, 1, 4):
            for tags in (fx.shared_tags(self.cfg), {'KitEnvironment': 'someone-else', 'KitSharedBase': self.cfg['shared_base']['id']}, {}):
                with self.subTest(index=index, tags=tags):
                    self.refused(self.mutate(index, tags_all=tags), reason='shared_or_foreign')

    def test_an_owned_looking_plan_over_a_resource_that_is_shared_or_missing_live_is_refused(self):
        self.refused(self.facts(), self.snapshot(retag={'i-0control': fx.shared_tags(self.cfg)}), 'not_owned_live')
        self.refused(self.facts(), self.snapshot(retag={'vol-0data': fx.contract_tags(self.cfg, 'someone-else')}), 'not_owned_live')
        self.refused(self.facts(), self.snapshot(drop=('i-0control',)), 'not_owned_live')
        self.refused(self.facts(), self.snapshot(drop=('vol-0data',)), 'not_owned_live')

    def test_an_id_the_plan_names_that_is_not_in_this_environments_live_inventory_is_refused(self):
        self.refused(self.mutate(0, id='i-0someoneelses'), reason='not_owned_live')
        self.refused(self.mutate(4, id='sg-0shared'), reason='not_owned_live')

    def test_attachments_need_both_ends_owned_live(self):
        self.refused(self.mutate(2, volume_id='vol-0shared'), reason='not_owned_live')
        self.refused(self.mutate(2, instance_id='i-0wireguard'), reason='not_owned_live')
        impostor = ('i-0control', fx.shared_tags(self.cfg))
        self.refused(self.facts(), self.snapshot(retag={'i-0control': fx.shared_tags(self.cfg)}), 'not_owned_live')

    def test_key_pairs_must_be_named_for_this_environment_and_tagged_for_it(self):
        self.refused(self.mutate(3, id='other-key', key_name='other-key'), reason='key_pair_name')
        self.refused(self.mutate(3, id=self.env + '-key', key_name=self.env + '-key'), reason='key_pair_name')    # the old, wrong scheme
        self.refused(self.mutate(3, tags_all=fx.shared_tags(self.cfg)), reason='shared_or_foreign')

    def test_dns_must_be_in_the_registered_zone_under_this_environments_domain_and_present_live(self):
        for fields in ({'zone_id': 'Z0OTHER'}, {'name': 'vpn.shared.example.org'}, {'name': 'evil-' + self.ctx['domain']},
                       {'name': 'other.' + self.ctx['domain'].split('.', 1)[1]}, {'name': self.ctx['domain'].split('.', 1)[1]},
                       {'type': 'CNAME'}, {'name': 'missing.' + self.ctx['domain']}):
            with self.subTest(fields=fields):
                self.refused(self.mutate(5, **fields), reason='dns_not_owned')
        no_zone = dict(self.ctx, zone_id=None)
        with self.assertRaises(ce.EvidenceRefused):
            ce.verify_facts(self.facts(), no_zone, self.snapshot())

    def test_a_dns_name_outside_the_domain_is_refused_even_if_a_snapshot_listed_it(self):
        snap = self.snapshot()
        snap['dns'] = snap['dns'] + ['vpn.shared.example.org A']
        self.refused(self.mutate(5, name='vpn.shared.example.org'), snap, 'dns_not_owned')

    def test_each_registered_environment_accepts_only_its_own_key_pair_even_when_names_share_a_prefix(self):
        names = {'sandboxkit': 'sandboxkit-sandboxkit-foundation', 'hackathon-small': 'sandboxkit-hackathon-small-foundation'}
        for env, own in names.items():
            other_env = next(e for e in names if e != env)
            ctx = ce.context(self.cfg, env)
            self.assertEqual(ctx['key_name'], own)
            plan = lambda name: fx.machines_changes(self.cfg, env)[:3] + [
                fx.change('aws_key_pair.foundation', 'aws_key_pair', {'id': name, 'key_name': name, 'tags_all': fx.contract_tags(self.cfg, env)})]

            def facts(changes):
                raw = fx.plan_bytes(changes)
                review = fx.review_bytes(raw, PLAN_SHA, REVISION)
                return ce.extract_facts(review, raw, ce.sha256(review), PLAN_SHA, REVISION)['facts']
            snap = ce.observe(env, self.cfg, fx.fake_aws(self.cfg, env), fx.NOW)
            with self.subTest(env=env, key='own'):
                self.assertIn(own, snap['ids'])
                self.assertNotIn(names[other_env], snap['ids'])                 # the other environment's pair is not in this inventory
                self.assertTrue(ce.verify_facts(facts(plan(own)), ctx, snap))
            with self.subTest(env=env, key='other environment'):
                with self.assertRaises(ce.EvidenceRefused) as caught:
                    ce.verify_facts(facts(plan(names[other_env])), ctx, snap)
                self.assertEqual(str(caught.exception), 'key_pair_name')

    def test_unknown_or_shared_foundation_resource_types_are_refused(self):
        for kind in ('aws_iam_role', 'aws_vpc', 'aws_s3_bucket', 'aws_nat_gateway', 'aws_kms_key', 'aws_subnet', 'google_compute_instance', ''):
            changes = fx.machines_changes(self.cfg, self.env) + [fx.change('x.y', kind, {'id': 'z', 'tags_all': fx.contract_tags(self.cfg, self.env)})]
            with self.subTest(kind=kind):
                self.refused(self.facts(changes), reason='unknown_type')

    def test_the_snapshot_must_be_this_environments_and_recent(self):
        snap = self.snapshot()
        for stale in (fx.NOW - dt.timedelta(minutes=16), fx.NOW + dt.timedelta(seconds=1)):
            with self.subTest(stale=stale), self.assertRaises(ce.EvidenceRefused):
                ce.check_fresh(dict(snap, observed_at=stale.strftime('%Y-%m-%dT%H:%M:%SZ')), self.env, fx.NOW)
        with self.assertRaises(ce.EvidenceRefused):
            ce.check_fresh(dict(snap, environment='other'), self.env, fx.NOW)
        ce.check_fresh(snap, self.env, fx.NOW)


if __name__ == '__main__':
    unittest.main()
