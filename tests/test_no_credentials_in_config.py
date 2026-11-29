"""The configuration holds identifiers, never credentials: a value scan, not only a key-name check.

tests/test_kit_environments.py already rejects secret-like key names. This test scans the VALUES, so a
credential pasted under an innocent key is caught too. `credential_findings` takes any JSON document, so
the same scan applies to the inputs a future generator writes from the config.
"""
import json
from pathlib import Path
import re
import unittest

KIT = Path(__file__).resolve().parents[1]

# Each pattern is a well-known credential shape. Dummy markers in tests/ fixtures are not scanned here.
PATTERNS = {
    'private key (PEM header)': re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY'),
    'AWS access key id': re.compile(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b'),
    'GitHub token': re.compile(r'\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b'),
    'JSON Web Token': re.compile(r'\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*'),
    'Slack token': re.compile(r'\bxox[abprs]-[A-Za-z0-9-]{10,}'),
}


def strings(node, path=''):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from strings(value, '%s/%s' % (path, key))
            yield path + '/<key>', str(key)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from strings(value, '%s/%d' % (path, index))
    elif isinstance(node, str):
        yield path, node


def credential_findings(document):
    """(location, kind) for every credential-shaped value or key in a parsed JSON document."""
    return [(path, kind) for path, text in strings(document) for kind, pattern in PATTERNS.items() if pattern.search(text)]


def scanned_files():
    files = [KIT / 'sandbox-kit.config.json']
    files += sorted((KIT / 'terraform/modules/kit-environments/test-fixtures').glob('*.json'))
    files += sorted((KIT / 'tests/golden').glob('*.json'))
    return files


class NoCredentialsInConfig(unittest.TestCase):
    def test_the_config_and_its_fixtures_hold_no_credential_shaped_value(self):
        for path in scanned_files():
            with self.subTest(file=str(path.relative_to(KIT))):
                self.assertEqual(credential_findings(json.loads(path.read_text())), [])

    def test_the_scan_finds_each_credential_shape(self):
        # Built from fragments so this file itself holds no credential-looking literal.
        samples = {
            'private key (PEM header)': '-----BEGIN ' + 'OPENSSH PRIVATE KEY-----',
            'AWS access key id': 'AKIA' + 'ABCDEFGHIJKLMNOP',
            'GitHub token': 'ghp' + '_' + 'a1B2c3D4e5F6g7H8i9J0k1L2',
            'JSON Web Token': 'eyJ' + 'hbGciOiJIUzI1' + '.' + 'eyJzdWIiOiIxMjM0NTY3' + '.' + 'c2lnbmF0dXJl',
            'Slack token': 'xox' + 'b-' + '1234567890-abcdefghij',
        }
        for kind, value in samples.items():
            with self.subTest(kind=kind):
                self.assertEqual([k for _, k in credential_findings({'any_innocent_key': value})], [kind])
                self.assertEqual([k for _, k in credential_findings({'nested': [{'deep': value}]})], [kind])

    def test_identifiers_are_not_mistaken_for_credentials(self):
        identifiers = {'account_id': '999900001111', 'state_bucket': 'mosip-sandbox-kit-tfstate-999900001111-ap-south-1',
                       'role': 'arn:aws:iam::999900001111:role/sandboxkit-actions-env-sandboxkit', 'ami_id': 'ami-00000000000000001',
                       'private_probe_ip': '10.0.1.85', 'repository': 'mosip-asia/sandbox-kit'}
        self.assertEqual(credential_findings(identifiers), [])

    def test_a_credential_in_a_key_name_is_found_as_well(self):
        key = 'AKIA' + 'ABCDEFGHIJKLMNOP'
        self.assertEqual([k for _, k in credential_findings({key: 'x'})], ['AWS access key id'])


if __name__ == '__main__':
    unittest.main()
