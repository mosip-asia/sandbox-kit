"""Execute the real cleanup runner branch against simulated AWS/SSH/Terraform.

No cloud, SSH, Terraform apply or key generation is performed. Source/artifact
contract checks have separate tests; this rehearsal starts with a reviewed bundle.
"""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from contextlib import ExitStack, redirect_stdout
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
import foundation_runner as runner


class CleanupExecution(unittest.TestCase):
    def execute(self, *, pin_mismatch=False, fixture_failure=False, stop_failure=False, foreign_plan=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(); (root / 'review').mkdir(mode=0o700)
            raw = b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + bytes(range(32))
            public = 'ssh-ed25519 ' + base64.b64encode(raw).decode()
            fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')
            hosts = {'sandboxkit-main-1': {'id': 'i-fixture-node', 'private_ip': '10.0.3.10'},
                     'sandboxkit-support-1': {'id': 'i-fixture-support', 'private_ip': '10.0.3.11'}}
            inputs = root / 'review/machines.tfvars.json'
            inputs.write_text(json.dumps({'configuration': {'environment_id': 'sandboxkit', 'profile': 'rdi-reference'},
                                         'foundation': {'ssh_public_key': public}}))
            review = {'schema_version': 1, 'scope': 'sandboxkit-small-foundation-test',
                'lock_sha256': runner.sha(KIT / 'upstream-lock.json'), 'source_hashes': runner.sources(),
                'plan_platform': 'linux_amd64', 'plan_workspace': str(KIT), 'remove_test_platform': True,
                'machine_inputs_sha256': runner.sha(inputs),
                'authenticated_host_fingerprints': {h['id']: fingerprint for h in hosts.values()}}
            review_path = root / 'review/review.json'; review_path.write_text(json.dumps(review))
            key = root / 'key'; key.write_text('fixture-only'); key.chmod(0o600)
            calls = []
            def run(argv, **kwargs):
                calls.append(argv); output = b''; code = 0
                if argv[0] == 'ssh-keygen': output = public.encode()
                elif argv[0] == 'terraform' and 'output' in argv: output = json.dumps({'hosts': hosts}).encode()
                elif argv[0] == 'aws' and 'describe-instances' in argv:
                    tags = [{'Key': k, 'Value': v} for k,v in {'KitEnvironment': 'sandboxkit', 'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': 'sandboxkit-sandbox-kit'}.items()]
                    output = json.dumps({'Reservations': [{'Instances': [{'InstanceId': h['id'], 'PrivateIpAddress': h['private_ip'], 'State': {'Name': 'running'}, 'Tags': tags} for h in hosts.values()]}]}).encode()
                elif argv[0] == 'aws' and 'get-console-output' in argv:
                    raise AssertionError('Reviewed fingerprints must not query rotated console output')
                elif argv[0] == 'ssh-keyscan':
                    material = base64.b64encode(b'wrong-key').decode() if pin_mismatch else public.split()[1]
                    output = (argv[-1] + ' ssh-ed25519 ' + material + '\n').encode()
                elif argv[0] == 'ssh' and 'sudo cat ' in argv[-1]: output = b'server: https://127.0.0.1:6443\n'
                elif argv[0] == 'ssh' and '--mode cleanup' in argv[-1] and fixture_failure: code = 1
                elif argv[0] == 'terraform' and 'show' in argv:
                    addresses = ['module.foundation_storage[0].helm_release.nfs',
                                 'module.foundation_storage[0].kubernetes_storage_class_v1.nfs["nfs-csi"]',
                                 'module.foundation_storage[0].kubernetes_storage_class_v1.nfs["nfs-csi-activemq"]']
                    if foreign_plan: addresses.append('module.shared.aws_instance.access')
                    output = json.dumps({'resource_changes': [{'mode': 'managed', 'address': a, 'change': {'actions': ['delete']}} for a in addresses]}).encode()
                elif argv[0] == 'aws' and 'stop-instances' in argv and stop_failure: code = 1
                return types.SimpleNamespace(returncode=code, stdout=output, stderr=b'protected synthetic failure' if code else b'')
            args = ['foundation_runner.py', '--profile', 'fixture-profile', '--bucket', 'mosip-sandbox-kit-tfstate-999900001111-ap-south-1',
                '--phase', 'cleanup', '--review', str(review_path), '--review-sha256', runner.sha(review_path),
                '--artifacts', str(root / 'artifacts'), '--ssh-key', str(key), '--work', str(root / 'work'), '--output', str(root / 'result.json')]
            error = None
            with ExitStack() as stack:
                stack.enter_context(patch.dict(os.environ, KIT_OPERATION_GUARD='environment/sandboxkit'))
                stack.enter_context(patch.object(sys, 'argv', args))
                stack.enter_context(patch.object(runner, 'session', return_value=(dict(os.environ), ['aws'])))
                stack.enter_context(patch.object(runner, 'verify_contract'))
                stack.enter_context(patch.object(runner, 'artifact_spec', return_value={}))
                stack.enter_context(patch.object(runner.subprocess, 'run', side_effect=run))
                stack.enter_context(redirect_stdout(io.StringIO()))
                try: runner.main()
                except (RuntimeError, ValueError) as failure: error = type(failure).__name__
            result = json.loads((root / 'result.json').read_bytes()) if (root / 'result.json').exists() else {}
            return result, calls, error

    @unittest.skipUnless((KIT / '.github/workflows/sandbox-kit-foundation.yml').is_file(), 'maintainer workflow not shipped')
    def test_legacy_cleanup_is_closed_before_fixture_platform_or_machine_mutation(self):
        result, calls, error = self.execute()
        self.assertEqual(error, 'ValueError')
        self.assertEqual(result, {})
        self.assertFalse(any(c[0] == 'terraform' and 'apply' in c for c in calls))
        self.assertFalse(any('stop-instances' in c or 'terminate-instances' in c for c in calls))
        self.assertFalse(any(c[0] == 'ssh' and '--mode cleanup' in c[-1] for c in calls))


if __name__ == '__main__': unittest.main()
