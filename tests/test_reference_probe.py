"""OBS persistence checks reuse the foundation probe without invented services."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
import foundation_probe as probe


class ObservationProbe(unittest.TestCase):
    def test_obs_script_asserts_original_nfs_data_without_database_or_activemq(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ['rwo', 'rwx']:
                (root / name).mkdir()
            def script(mode):
                docs = probe.fixtures('locked-fixture-image', '10.20.2.10', b'', mode, observation=True)
                self.assertFalse(any(d['kind'] == 'Secret' for d in docs))
                self.assertEqual({d['spec']['storageClassName'] for d in docs if d['kind'] == 'PersistentVolumeClaim'}, {'nfs-csi'})
                pod = docs[-1]
                self.assertFalse(any(e['name'].startswith('PG') for e in pod['spec']['containers'][0]['env']))
                body = pod['spec']['containers'][0]['command'][2]
                self.assertNotIn('psql', body)
                for name in ['rwo', 'rwx']:
                    body = body.replace('/'+name+'/proof', str(root / name / 'proof'))
                # macOS sha256sum lacks GNU's --status; retain equivalent SHA
                # checking in the workstation test. Linux uses locked coreutils.
                if sys.platform == 'darwin':
                    body = body.replace('sha256sum --check --status', 'shasum -a 256 --check --status')
                return subprocess.run(['/bin/sh', '-c', body], env=dict(os.environ, MODE=mode), capture_output=True)
            self.assertEqual(script('write').returncode, 0)
            self.assertEqual(script('assert').returncode, 0)
            (root/'rwo/proof').unlink()
            self.assertNotEqual(script('assert').returncode, 0)
            self.assertFalse((root/'rwo/proof').exists())

    def test_obs_assert_cli_never_applies_claims_or_database_credentials(self):
        calls = []
        wrong_server = False
        def run(command, **kwargs):
            calls.append((command, kwargs.get('input')))
            output = ''
            if 'logs' in command:
                output = json.dumps({'nfs_file_hashes': True})
            elif 'get' in command and 'pvc' in command:
                name = command[command.index('pvc')+1]
                output = json.dumps({'status': {'phase': 'Bound'}, 'spec': {'volumeName': name, 'storageClassName': 'nfs-csi'}})
            elif 'get' in command and 'pv' in command:
                name = command[command.index('pv')+1]
                output = json.dumps({'spec': {'persistentVolumeReclaimPolicy': 'Retain', 'csi': {'driver': 'nfs.csi.k8s.io', 'volumeHandle': name, 'volumeAttributes': {'server': '10.20.1.10' if wrong_server else '10.20.2.10', 'share': '/srv/nfs/mosip/sandboxkit.sandbox.fixture.invalid'}}}})
            return types.SimpleNamespace(returncode=0, stdout=output)
        argv = ['probe', '--lock', str(KIT/'upstream-lock.json'), '--server', '10.20.2.10', '--cluster', 'observ', '--environment', 'sandboxkit', '--domain', 'sandboxkit.sandbox.fixture.invalid', '--mode', 'assert', '--execute-reviewed-test']
        with patch('sys.argv', argv), patch.object(probe.subprocess, 'run', side_effect=run), contextlib.redirect_stdout(io.StringIO()):
            probe.main()
        applied = [json.loads(data) for command, data in calls if 'apply' in command]
        self.assertEqual([d['kind'] for d in applied], ['Pod'])
        self.assertEqual(applied[0]['metadata']['namespace'], 'kit-foundation-test-observ')
        self.assertEqual(applied[0]['metadata']['labels']['sandbox-kit-environment'], 'sandboxkit-sandbox-kit')
        wrong_server = True
        with patch('sys.argv', argv), patch.object(probe.subprocess, 'run', side_effect=run), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(ValueError):
            probe.main()


if __name__ == '__main__':
    unittest.main()
