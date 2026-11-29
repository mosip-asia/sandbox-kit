"""Missing data, changed credentials and injected SQL cannot satisfy bootstrap."""
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from reference_postgres import PostgresCollector, validate_contract


class PostgreSQL(unittest.TestCase):
    def setUp(self):
        self.contract = {'version': 'independent-source-pin', 'tables': {'master.reference':
            {'columns': ['code', 'name'], 'minimum_rows': 1, 'data_sha256': 'a' * 64}}}
        self.calls = []
        self.result = {'rows': 2, 'data_sha256': 'a' * 64}
    def invoke(self, phase, argv, timeout, input):
        self.calls.append((argv, input))
        return json.dumps(self.result).encode()
    def test_actual_projection_is_readonly_and_does_not_output_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / 'service'; path.write_bytes(b'protected'); path.chmod(0o600)
            with patch.dict(os.environ, {'PGSERVICEFILE': str(path)}, clear=True):
                collector = PostgresCollector(self, path, hashlib.sha256(b'protected').hexdigest(), 'main')
                report = json.loads(collector.verify(self.contract))
                self.assertEqual(report['applied_version'], 'independent-source-pin')
                self.assertFalse(report['migration_history_attested'])
                self.assertIn(b'BEGIN TRANSACTION READ ONLY', self.calls[0][1])
                self.assertIn(b'row_to_json(r)::text', self.calls[0][1])
                for result in ({'rows': 0, 'data_sha256': 'a' * 64}, {'rows': 2, 'data_sha256': 'b' * 64}, {}):
                    self.result = result
                    with self.assertRaises(ValueError): collector.verify(self.contract)
                path.write_bytes(b'changed')
                with self.assertRaises(ValueError): collector.verify(self.contract)
    def test_sql_injection_missing_hash_and_empty_projection_fail(self):
        for name, change in [('injection', {'columns': ['code); DROP DATABASE master;']}),
                             ('hash', {'data_sha256': ''}), ('columns', {'columns': []})]:
            bad = copy.deepcopy(self.contract); bad['tables']['master.reference'].update(change)
            with self.subTest(name=name), self.assertRaises(ValueError): validate_contract(bad)
        with self.assertRaises(ValueError): validate_contract({'version': 'pin', 'tables': {}})


if __name__ == '__main__': unittest.main()
