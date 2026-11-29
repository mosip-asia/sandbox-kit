"""Reuse for 30 days, renewal, and install-if-newer for the issued certificate in the protected store."""
import datetime as dt
import io
import json
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(KIT / 'scripts/operations'), str(KIT / 'scripts/implementation'), str(KIT / 'tests')]
import tls_issue_runner as runner
import tls_store
from test_tls_store import make_pair, DOMAIN

BUCKET, ACCOUNT, KMS, ENV = 'bucket', '111122223333', 'arn:kms', 'e1'
OWNERSHIP = 'environments/e1/chain-ownership.json'


class S3:
    """Conditional-write S3 with ETags and version history for the ownership object."""
    def __init__(self):
        self.objects, self.n, self.puts, self.fail_put_after = {}, 0, [], None

    def put_object(self, **kw):
        key = kw['Key']
        if self.fail_put_after is not None and len(self.puts) >= self.fail_put_after:
            raise RuntimeError('boom')
        if kw.get('IfMatch'):
            if key not in self.objects or self.objects[key][1] != kw['IfMatch']:
                raise RuntimeError('PreconditionFailed')
        elif key in self.objects:
            e = RuntimeError('exists'); e.response = {'Error': {'Code': 'PreconditionFailed'}}; raise e
        assert kw['ServerSideEncryption'] == 'aws:kms'
        self.n += 1
        self.objects[key] = (kw['Body'], '"v%d"' % self.n)
        self.puts.append(key)

    def get_object(self, **kw):
        body, etag = self.objects[kw['Key']]
        return {'Body': io.BytesIO(body), 'ETag': etag}

    def list_object_versions(self, **kw):
        rows = [{'Key': k, 'IsLatest': True} for k in self.objects if k == kw['Prefix']]
        return {'IsTruncated': False, 'Versions': rows}

    def seed(self, cert, key, cluster='main'):
        self.put_object(Key=tls_store.key(ENV, cluster, 'crt'), Body=cert, ServerSideEncryption='aws:kms')
        self.put_object(Key=tls_store.key(ENV, cluster, 'key'), Body=key, ServerSideEncryption='aws:kms')
        self.puts.clear()


def go(s3, server='production', renew_now=False, issued=None, now=None):
    calls = []
    def issue():
        calls.append(1)
        return issued
    outcome = runner.run(ENV, server, renew_now, client=s3, bucket=BUCKET, account=ACCOUNT, kms_arn=KMS, domain=DOMAIN, profile='hackathon',
                         issue_fn=issue, now=now)
    return outcome, calls


class Reuse(unittest.TestCase):
    def test_a_stored_certificate_valid_for_more_than_30_days_is_reused_and_nothing_is_issued(self):
        s3 = S3(); s3.seed(*make_pair(days=60))
        outcome, issued = go(s3)
        self.assertEqual((outcome, issued, s3.puts), ('reused', [], []))
        self.assertEqual(tls_store.reuse_state(s3, BUCKET, ACCOUNT, ENV, DOMAIN, 'hackathon'), {'main': 'reuse'})

    def test_the_boundary_is_30_days(self):
        for days, expected in ((45, 'reuse'), (20, 'renew')):
            s3 = S3(); s3.seed(*make_pair(days=days))
            self.assertEqual(tls_store.reuse_state(s3, BUCKET, ACCOUNT, ENV, DOMAIN, 'hackathon')['main'], expected, days)

    def test_renew_now_issues_even_when_reusable_but_installs_only_a_later_expiry(self):
        s3 = S3(); s3.seed(*make_pair(days=60))
        outcome, issued = go(s3, renew_now=True, issued=make_pair(days=80))
        self.assertEqual((outcome, len(issued)), ('installed:replaced', 1))
        s3 = S3(); s3.seed(*make_pair(days=60))
        outcome, _ = go(s3, renew_now=True, issued=make_pair(days=40))
        self.assertEqual((outcome, s3.puts), ('installed:unchanged', []))                     # an older certificate never replaces a newer one

    def test_staging_always_proves_the_path_and_never_writes(self):
        for seeded in (None, make_pair(days=60)):
            s3 = S3()
            if seeded:
                s3.seed(*seeded)
            outcome, issued = go(s3, server='staging', issued=make_pair(days=80))
            self.assertEqual((outcome, len(issued), s3.puts), ('staging-proved', 1, []))


class SuppliedPair(unittest.TestCase):
    def test_a_supplied_wildcard_pair_is_validated_and_stored_for_both_rdi_clusters(self):
        cert, key = make_pair(days=80)
        issue, supplied = runner.certificate_source({'TLS_CERT': cert.decode(), 'TLS_KEY': key.decode()}, lambda: self.fail('ACME used'))
        self.assertTrue(supplied)
        s3 = S3()
        outcome = runner.run(ENV, 'production', supplied, client=s3, bucket=BUCKET, account=ACCOUNT, kms_arn=KMS,
                             domain=DOMAIN, profile='rdi-reference', issue_fn=issue)
        self.assertEqual(outcome, 'installed:created,created')
        for cluster in ('main', 'observ'):
            self.assertEqual(tls_store.read_pair(s3, BUCKET, ACCOUNT, ENV, cluster), (cert, key))


class Renewal(unittest.TestCase):
    def test_a_missing_pair_is_created_once_and_a_due_pair_is_replaced_by_a_later_one(self):
        s3 = S3()
        self.assertEqual(go(s3, issued=make_pair(days=80))[0], 'installed:created')
        self.assertEqual(len(s3.puts), 2)
        s3 = S3(); s3.seed(*make_pair(days=20))
        new_cert, new_key = make_pair(days=85)
        self.assertEqual(go(s3, issued=(new_cert, new_key))[0], 'installed:replaced')
        self.assertEqual(tls_store.read_pair(s3, BUCKET, ACCOUNT, ENV, 'main'), (new_cert, new_key))

    def test_an_unusable_stored_pair_is_replaced_by_any_valid_one(self):
        cert, _ = make_pair(days=60); _, other_key = make_pair(days=60)
        s3 = S3(); s3.seed(cert, other_key)                                                    # key does not match
        self.assertEqual(go(s3, issued=make_pair(days=30))[0], 'installed:replaced')

    def test_replacement_is_conditional_and_a_concurrent_writer_is_not_overwritten(self):
        s3 = S3(); s3.seed(*make_pair(days=20))
        original_get, reads = s3.get_object, []
        def racing_get(**kw):
            response = original_get(**kw)
            reads.append(kw['Key'])
            if kw['Key'].endswith('.key') and len([k for k in reads if k.endswith('.key')]) == 2:   # after the installer's own read
                s3.objects[kw['Key']] = (b'other writer', '"other"')
            return response
        s3.get_object = racing_get
        with self.assertRaises(tls_store.TlsRefused) as caught:
            go(s3, issued=make_pair(days=85))
        self.assertEqual(caught.exception.code, 'ReplaceFailed')
        self.assertEqual(s3.objects[tls_store.key(ENV, 'main', 'key')][0], b'other writer')

    def test_a_replacement_that_fails_between_the_two_objects_is_found_by_the_next_check_and_healed_by_the_next_run(self):
        s3 = S3(); s3.seed(*make_pair(days=20))
        s3.fail_put_after = 1                                                                  # the key is replaced, the certificate is not
        with self.assertRaises(tls_store.TlsRefused):
            go(s3, issued=make_pair(days=85))
        self.assertEqual(tls_store.reuse_state(s3, BUCKET, ACCOUNT, ENV, DOMAIN, 'hackathon'), {'main': 'invalid'})
        with self.assertRaises(tls_store.TlsRefused):                                           # the preflight refuses it too
            tls_store.check(s3, BUCKET, ACCOUNT, ENV, DOMAIN, 'hackathon')
        s3.fail_put_after = None
        self.assertEqual(go(s3, issued=make_pair(days=85))[0], 'installed:replaced')
        tls_store.check(s3, BUCKET, ACCOUNT, ENV, DOMAIN, 'hackathon')

    def test_a_replacement_is_refused_while_a_chain_holds_the_environment(self):
        for record, expected in (({'status': 'held'}, 'EnvironmentBusy'), ({'status': 'released'}, None)):
            s3 = S3(); s3.seed(*make_pair(days=20))
            s3.put_object(Key=OWNERSHIP, Body=json.dumps(record).encode(), ServerSideEncryption='aws:kms')
            s3.puts.clear()
            if expected:
                with self.assertRaises(tls_store.TlsRefused) as caught:
                    go(s3, issued=make_pair(days=85))
                self.assertEqual((caught.exception.code, s3.puts), (expected, []))
            else:
                self.assertEqual(go(s3, issued=make_pair(days=85))[0], 'installed:replaced')

    def test_an_issued_certificate_for_another_domain_is_refused_before_any_write(self):
        s3 = S3(); s3.seed(*make_pair(days=20))
        with self.assertRaises(tls_store.TlsRefused) as caught:
            go(s3, issued=make_pair(domain='other.example.org', days=85))
        self.assertEqual((caught.exception.code, s3.puts), ('DomainMismatch', []))


class Preflight(unittest.TestCase):
    def test_the_preflight_accepts_an_issued_stored_pair_from_seven_days_up_and_refuses_less(self):
        for days, accepted in ((20, True), (60, True), (5, False)):
            s3 = S3(); s3.seed(*make_pair(days=days))
            if accepted:
                tls_store.check(s3, BUCKET, ACCOUNT, ENV, DOMAIN, 'hackathon')
            else:
                with self.assertRaises(tls_store.TlsRefused):
                    tls_store.check(s3, BUCKET, ACCOUNT, ENV, DOMAIN, 'hackathon')


if __name__ == '__main__':
    unittest.main()
