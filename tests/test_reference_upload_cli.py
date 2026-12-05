"""Exercise the real AWS CLI parser for protected workflow handoff uploads."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


KIT = Path(__file__).resolve().parents[1]
WORKFLOW = KIT / '.github/workflows/sandbox-kit-reference-stages.yml'


class ReferenceUploadCli(unittest.TestCase):
    @unittest.skipUnless(shutil.which('aws'), 'AWS CLI is required for its argument parser')
    def test_protected_handoff_uploads_use_supported_cli_options(self):
        text = WORKFLOW.read_text()
        commands = re.findall(
            r'aws --region "\$REGION" s3api put-object --bucket "\$BUCKET" \\\n'
            r'\s*--key [^\n]+ \\\n\s*--expected-bucket-owner [^\n]+ > /dev/null', text)
        self.assertEqual(len(commands), 4, 'All four protected handoffs must use s3api put-object')
        with tempfile.TemporaryDirectory() as directory:
            for name in ('capacity-foundation-inventory.json', 'hosts-host-handoff.json', 'public-entry-main.kubeconfig'):
                (Path(directory) / name).write_text('synthetic test input')
            env = dict(os.environ, AWS_EC2_METADATA_DISABLED='true', REGION='ap-south-1',
                       BUCKET='synthetic-bucket', ENVIRONMENT='example', GITHUB_RUN_ID='123',
                       RUNNER_TEMP=directory, ACCOUNT='123456789012', KMS_KEY_ARN='synthetic-key')
            for command in commands:
                self.assertIn('--server-side-encryption aws:kms --ssekms-key-id "$KMS_KEY_ARN"', command)
                # Skeleton output validates arguments locally and never sends a request.
                check = command.replace(' > /dev/null', ' --generate-cli-skeleton output > /dev/null')
                result = subprocess.run(['bash', '-c', check], env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()
