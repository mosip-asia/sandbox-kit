"""Tests for external TLS pair validation and one-time storage."""
import datetime as dt
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))

import tls_store

DOMAIN = 'e1.example.org'


def make_pair(domain=DOMAIN, days=90, san=None):
    with tempfile.TemporaryDirectory() as directory:
        cert, key = Path(directory, 'c.pem'), Path(directory, 'k.pem')
        names = san if san is not None else 'DNS:%s,DNS:*.%s' % (domain, domain)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
                        '-keyout', str(key), '-out', str(cert), '-days', str(days), '-subj', '/CN=' + domain,
                        '-addext', 'subjectAltName=' + names], check=True, capture_output=True)
        return cert.read_bytes(), key.read_bytes()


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


def refused(token, *args):
    try:
        tls_store.validate(*args)
    except tls_store.TlsRefused as exc:
        return exc.code == token
    return False


class TlsStoreTests(unittest.TestCase):
    def test_good_pair_passes_and_refusals_carry_fixed_tokens_only(self):
        cert, key = make_pair()
        tls_store.validate(cert, key, DOMAIN)
        other_cert, other_key = make_pair()
        self.assertTrue(refused('KeyMismatch', cert, other_key, DOMAIN))
        self.assertTrue(refused('DomainMismatch', cert, key, 'other.example.org'))
        wild_missing, wild_key = make_pair(san='DNS:%s' % DOMAIN)
        self.assertTrue(refused('DomainMismatch', wild_missing, wild_key, DOMAIN))
        short, short_key = make_pair(days=5)
        self.assertTrue(refused('Expiring', short, short_key, DOMAIN))
        self.assertTrue(refused('NotPem', b'junk', key, DOMAIN))
        self.assertTrue(refused('Size', 'text', key, DOMAIN))
        future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=86)
        self.assertTrue(refused('Expiring', cert, key, DOMAIN, future))

    def test_store_writes_once_and_check_reads_back(self):
        cert, key = make_pair()
        client = Client()
        tls_store.store(client, 'b', '123456789012', 'kms', 'e1', DOMAIN, 'main', cert, key)
        self.assertEqual(set(client.objects), {'environments/e1/external/tls/main.crt', 'environments/e1/external/tls/main.key'})
        tls_store.check(client, 'b', '123456789012', 'e1', DOMAIN, 'hackathon')
        with self.assertRaises(tls_store.TlsRefused) as caught:
            tls_store.store(client, 'b', '123456789012', 'kms', 'e1', DOMAIN, 'main', cert, key)
        self.assertEqual(caught.exception.code, 'Exists')

    def test_check_requires_every_cluster_of_the_profile(self):
        cert, key = make_pair()
        client = Client()
        tls_store.store(client, 'b', '123456789012', 'kms', 'e1', DOMAIN, 'main', cert, key)
        with self.assertRaises(tls_store.TlsRefused) as caught:
            tls_store.check(client, 'b', '123456789012', 'e1', DOMAIN, 'rdi-reference')
        self.assertEqual(caught.exception.code, 'Missing')

    def test_invalid_pair_writes_nothing(self):
        cert, key = make_pair()
        _, other_key = make_pair()
        client = Client()
        with self.assertRaises(tls_store.TlsRefused):
            tls_store.store(client, 'b', '123456789012', 'kms', 'e1', DOMAIN, 'main', cert, other_key)
        self.assertEqual(client.objects, {})


if __name__ == '__main__':
    unittest.main()
