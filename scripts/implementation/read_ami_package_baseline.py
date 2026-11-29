#!/usr/bin/env python3
"""Read an approved isolated AMI probe through EC2 read APIs; no cloud mutation."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'operations'))
from aws_session import add_auth_arguments, session
from kit_environments import load, reference_identity


def decode_console(output):
    if 'KIT_AMI_BASELINE_BEGIN' not in output:
        output = base64.b64decode(output, validate=True).decode()
    # EC2 can insert transport timestamps inside a long serial-console line.
    # Strip only that exact framing; zlib and the embedded SHA still validate
    # the reconstructed payload. Do not discard arbitrary non-base64 bytes.
    output = re.sub(r'\[\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}\]', '', output)
    match = re.search(r'KIT_AMI_BASELINE_BEGIN\s+([A-Za-z0-9+/=]+)\s+KIT_AMI_BASELINE_END', output)
    if not match:
        return None
    packed = base64.b64decode(match[1], validate=True)
    stream = zlib.decompressobj()
    raw = stream.decompress(packed, 2 * 1024 * 1024)
    if not stream.eof or stream.unused_data or stream.unconsumed_tail:
        raise ValueError('Oversized or invalid baseline envelope')
    payload = json.loads(raw)
    if (payload['schema_version'] != 1 or payload['os'] != {'ID': 'ubuntu', 'VERSION_ID': '24.04', 'VERSION_CODENAME': 'noble'}
            or payload['architecture'] != 'amd64' or len(payload['status']) > 1024 * 1024
            or hashlib.sha256(payload['status'].encode()).hexdigest() != payload['status_sha256']):
        raise ValueError('Unsupported or corrupt baseline')
    return payload


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_auth_arguments(parser)
    ref = reference_identity()
    parser.add_argument('--account', default=ref['account'], choices=[ref['account']])
    parser.add_argument('--region', default=ref['region'], choices=[ref['region']])
    parser.add_argument('--instance-id', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r'i-[0-9a-f]{17}', args.instance_id):
        raise ValueError('Invalid instance ID')
    env, aws = session(args)
    def read(*command):
        return json.loads(subprocess.check_output(aws + ['--cli-connect-timeout', '10', '--cli-read-timeout', '20', *command, '--output', 'json'], env=env))
    rows = read('ec2', 'describe-instances', '--instance-ids', args.instance_id)['Reservations']
    hosts = [host for row in rows for host in row['Instances']]
    if len(hosts) != 1:
        raise ValueError('Exactly one probe required')
    host = hosts[0]; tags = {tag['Key']: tag['Value'] for tag in host.get('Tags', [])}
    if (host['ImageId'] != load()['compute']['ami_id'] or host['InstanceType'] != 't3a.micro'
            or host.get('PublicIpAddress') or tags.get('KitPurpose') != 'ami-package-baseline'
            or tags.get('created-by-sandbox-kit') != 'true' or tags.get('sandbox-kit-environment') != ref['label']):
        raise ValueError('Unapproved probe identity')
    actual = base64.b64decode(read('ec2', 'describe-instance-attribute', '--instance-id', args.instance_id, '--attribute', 'userData')['UserData']['Value'])
    expected = Path('terraform/checks/ami-package-baseline/capture-packages.sh').read_bytes()
    if actual != expected:
        raise ValueError('Probe user data differs from the published read-only capture')
    payload = None
    for attempt in range(36):
        text = read('ec2', 'get-console-output', '--instance-id', args.instance_id, '--latest').get('Output', '')
        if text:
            try:
                payload = decode_console(text)
            except (ValueError, UnicodeError):
                # An incomplete console fragment is not accepted as a baseline.
                if 'KIT_AMI_BASELINE_END' in text:
                    raise
            if payload:
                break
        time.sleep(10)
    if not payload:
        raise RuntimeError('Complete package baseline unavailable within six minutes')
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output/'ami-baseline.status').write_text(payload.pop('status'))
    payload.update(ami=host['ImageId'], instance_id=args.instance_id, owner_account=args.account,
                   user_data_sha256=hashlib.sha256(actual).hexdigest(), cloud_actions='read-only EC2 inventory/console', packages_installed=False)
    (args.output/'ami-baseline.json').write_text(json.dumps(payload, indent=2)+'\n')
    print(json.dumps({'ami_baseline_verified': True, 'package_count': payload['package_count'], 'status_sha256': payload['status_sha256']}))


if __name__ == '__main__':
    main()
