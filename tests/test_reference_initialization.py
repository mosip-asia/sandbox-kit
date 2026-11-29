"""Crash/partial-run receipts must never replay destructive bootstrap."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
from reference_initialization import run_initialization


class Initialization(unittest.TestCase):
    def test_completed_bootstrap_reconciles_without_reinitialization(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, KIT_OPERATION_GUARD='environment/sandboxkit'):
            path = Path(directory).resolve() / 'schema.json'; calls = []
            def verify(): calls.append('verify'); return b'{"status":"verified","applied_version":"pin"}'
            def initialize(): calls.append('initialize')
            result = run_initialization(path, 'sandboxkit', 'pin', 'a' * 64, lambda: True, initialize, verify)
            self.assertTrue(result['initialized'])
            result = run_initialization(path, 'sandboxkit', 'pin', 'a' * 64, lambda: False, initialize, verify)
            self.assertTrue(result['reconciled'])
            self.assertEqual(calls, ['initialize', 'verify', 'verify'])
            with self.assertRaises(ValueError):
                run_initialization(path, 'sandboxkit', 'different', 'a' * 64, lambda: True, initialize, verify)

    def test_failed_or_interrupted_bootstrap_leaves_nonreplayable_receipt(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, KIT_OPERATION_GUARD='environment/sandboxkit'):
            path = Path(directory).resolve() / 'schema.json'; calls = []
            def fail(): calls.append('initialize'); raise RuntimeError('interrupted')
            with self.assertRaises(RuntimeError):
                run_initialization(path, 'sandboxkit', 'pin', 'a' * 64, lambda: True, fail, lambda: b'{}')
            self.assertEqual(json.loads(path.read_bytes())['status'], 'started')
            with self.assertRaises(ValueError):
                run_initialization(path, 'sandboxkit', 'pin', 'a' * 64, lambda: True, fail, lambda: b'{}')
            self.assertEqual(calls, ['initialize'])

    def test_existing_destination_and_unverified_outcome_never_accept(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, KIT_OPERATION_GUARD='environment/sandboxkit'):
            path = Path(directory).resolve() / 'schema.json'; calls = []
            with self.assertRaises(ValueError):
                run_initialization(path, 'sandboxkit', 'pin', 'a' * 64, lambda: False, lambda: calls.append('init'), lambda: b'{}')
            self.assertEqual(calls, []); self.assertFalse(path.exists())
            with self.assertRaises(ValueError):
                run_initialization(path, 'sandboxkit', 'pin', 'a' * 64, lambda: True, lambda: None, lambda: b'{"status":"verified"}')
            self.assertEqual(json.loads(path.read_bytes())['status'], 'started')


if __name__ == '__main__': unittest.main()
