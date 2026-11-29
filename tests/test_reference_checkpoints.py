"""Runner checkpoint restore rejects tampering, replay scope and partial inventories."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
from reference_checkpoints import bundle, restore, run_checkpointed_initialization


class Checkpoints(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve(); self.receipts = self.root / 'receipts'; self.receipts.mkdir(mode=0o700)
        self.binding = {'environment': 'sandboxkit', 'operation_id': 'reviewed-run', 'source_sha256': 'a' * 64, 'lock_sha256': 'b' * 64}
        self.expected = {'schema.json': {'version': 'locked-version', 'inputs_sha256': 'c' * 64}}
        self.guard = patch.dict(os.environ, KIT_OPERATION_GUARD='environment/sandboxkit'); self.guard.start(); self.addCleanup(self.guard.stop)
        self.receipt = self.receipts / 'schema.json'
        self.receipt.write_text(json.dumps({'binding': {'environment': 'sandboxkit', **self.expected['schema.json']}, 'status': 'started'})); self.receipt.chmod(0o600)

    def checkpoint(self, data=None):
        path = self.root / 'checkpoint'
        raw = bundle(self.receipts, self.binding, self.expected) if data is None else data
        path.write_bytes(raw); path.chmod(0o600)
        return path, hashlib.sha256(raw).hexdigest()

    def test_roundtrip_preserves_incomplete_state_and_private_modes(self):
        path, digest = self.checkpoint()
        destination = self.root / 'restored'
        result = restore(path, digest, destination, self.binding, self.expected)
        self.assertFalse(result['runtime_accepted'])
        self.assertEqual((destination / 'schema.json').read_bytes(), self.receipt.read_bytes())
        self.assertEqual((destination / 'schema.json').stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads((destination / 'schema.json').read_bytes())['status'], 'started')
        with self.assertRaises(ValueError): restore(path, digest, destination, self.binding, self.expected)

    def test_changed_bundle_scope_and_missing_receipts_reject_before_restore(self):
        path, digest = self.checkpoint()
        with self.assertRaises(ValueError): restore(path, 'd' * 64, self.root / 'bad', self.binding, self.expected)
        with self.assertRaises(ValueError): restore(path, digest, self.root / 'bad', {**self.binding, 'operation_id': 'different'}, self.expected)
        raw = json.loads(path.read_bytes()); raw['receipts'] = {}
        path, digest = self.checkpoint(json.dumps(raw).encode())
        with self.assertRaises(ValueError): restore(path, digest, self.root / 'bad', self.binding, self.expected)
        self.assertFalse((self.root / 'bad').exists())

    def test_unknown_receipt_and_wrong_guard_reject(self):
        (self.receipts / 'unknown.json').write_text('{}')
        with self.assertRaises(ValueError): bundle(self.receipts, self.binding, self.expected)
        with patch.dict(os.environ, KIT_OPERATION_GUARD='environment/other'), self.assertRaises(ValueError):
            bundle(self.receipts, self.binding, self.expected)

    def test_checkpoint_publication_precedes_mutation_and_verification_publication(self):
        self.receipt.unlink(); events = []
        def publish():
            events.append('publish-' + json.loads(self.receipt.read_bytes())['status'])
            return {'sha256': 'd' * 64, 'reference': 'protected-checkpoint-version'}
        def initialize(): events.append('initialize')
        def verify(): events.append('verify'); return b'{"status":"verified","applied_version":"locked-version"}'
        result = run_checkpointed_initialization(self.receipt, 'sandboxkit', 'locked-version', 'c' * 64, lambda: True, initialize, verify, publish)
        self.assertTrue(result['initialized'])
        self.assertEqual(events, ['publish-started', 'initialize', 'verify', 'publish-verified'])
        events.clear()
        run_checkpointed_initialization(self.receipt, 'sandboxkit', 'locked-version', 'c' * 64, lambda: False, initialize, verify, publish)
        self.assertEqual(events, ['verify', 'publish-verified'])

    def test_malformed_publication_and_tampered_receipt_content_reject(self):
        self.receipt.unlink(); events = []
        with self.assertRaises(ValueError):
            run_checkpointed_initialization(self.receipt, 'sandboxkit', 'locked-version', 'c' * 64, lambda: True, lambda: events.append('initialize'), lambda: b'{}', lambda: None)
        self.assertEqual(events, [])
        path, digest = self.checkpoint()
        raw = json.loads(path.read_bytes())
        raw['receipts']['schema.json']['sha256'] = 'e' * 64
        path, digest = self.checkpoint(json.dumps(raw).encode())
        with self.assertRaises(ValueError): restore(path, digest, self.root / 'bad', self.binding, self.expected)
        self.assertFalse((self.root / 'bad').exists())

    def test_symlink_receipt_and_public_restore_parent_reject(self):
        raw = self.receipt.read_bytes(); self.receipt.unlink()
        target = self.root / 'source'; target.write_bytes(raw); target.chmod(0o600)
        self.receipt.symlink_to(target)
        with self.assertRaises(ValueError): bundle(self.receipts, self.binding, self.expected)
        self.receipt.unlink(); self.receipt.write_bytes(raw); self.receipt.chmod(0o600)
        path, digest = self.checkpoint()
        public = self.root / 'public'; public.mkdir(mode=0o755); public.chmod(0o755)
        with self.assertRaises(ValueError): restore(path, digest, public / 'bad', self.binding, self.expected)

    def test_failed_publication_prevents_initialization_and_preserves_started_receipt(self):
        self.receipt.unlink(); events = []
        def publish(): raise OSError('storage unavailable')
        with self.assertRaises(OSError):
            run_checkpointed_initialization(self.receipt, 'sandboxkit', 'locked-version', 'c' * 64, lambda: True, lambda: events.append('initialize'), lambda: b'{}', publish)
        self.assertEqual(events, [])
        self.assertEqual(json.loads(self.receipt.read_bytes())['status'], 'started')


if __name__ == '__main__': unittest.main()
