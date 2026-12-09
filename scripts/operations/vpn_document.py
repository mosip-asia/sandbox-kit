#!/usr/bin/env python3
"""Keep the `SandboxKit-VpnPeers` SSM document in step with this commit, and say which version a command may use.

The document carries the gateway program (`vpn_gateway_peers.py`). Terraform (`terraform/modules/shared-access/vpn-peers.tf`) builds it from
that file when the shared base is applied, so a change to the program, such as the personal VPN limit, reaches the gateway only when the
document is updated. This module is the one place that decides whether the document the gateway would run is the one this commit expects:

* `expected_content` rebuilds the document exactly as vpn-peers.tf does (a test checks each literal against that file);
* `inspect` reads the live `$DEFAULT` version: its number, the hash AWS computed for it, and its content, and refuses unless the hash
  AWS reports is the SHA-256 of the content it returned and describe and get agree on the version;
* `verify` returns `{'version', 'hash'}` only when that content equals the expected content, otherwise it raises `Stale`;
* `check` is the same read as `verify` but never fails: it reports `current=true` with the pin, or `current=false`, so a workflow can skip the reconcile job;
* `ensure` first makes `$DEFAULT` the matching version when a matching version exists but is not the default (a partly applied
  update leaves `$LATEST` right and `$DEFAULT` old), and then verifies. It never creates a version: that is Terraform's change, reviewed.

A command that uses the document must name the verified numeric version and hash (`send-command --document-version --document-hash`),
so AWS itself refuses to run any other content, even if the default is changed between the check and the command.

Nothing here prints a program line or a value from the document; failures carry a fixed code.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

KIT = Path(__file__).resolve().parents[2]
NAME = 'SandboxKit-VpnPeers'
PROGRAM = KIT / 'scripts/operations/vpn_gateway_peers.py'
DESCRIPTION = 'Register, replace, revoke or list personal WireGuard peers (public keys only).'
SENTINEL = 'KIT_VPN_PROGRAM'
CODES = {
    'shared_base_stale': 'The VPN gateway document SandboxKit-VpnPeers does not match this commit.',
    'document_unreadable': 'The VPN gateway document could not be read.',
}


class Stale(ValueError):
    def __init__(self, code, detail=''):
        super().__init__(CODES.get(code, code))
        self.code = code
        self.detail = detail


def expected_content(program_text=None):
    """The document content as a dict, built the way vpn-peers.tf builds it from the program text."""
    program = PROGRAM.read_text() if program_text is None else program_text
    return {
        'schemaVersion': '2.2',
        'description': DESCRIPTION,
        'parameters': {'Request': {'type': 'String', 'allowedPattern': '^[A-Za-z0-9+/=]+$', 'maxChars': 4000, 'description': 'Base64 JSON request'}},
        'mainSteps': [{'action': 'aws:runShellScript', 'name': 'vpnPeers', 'inputs': {'runCommand': (
            ['set -eu', 'umask 077', "cat > /usr/local/sbin/kit-vpn-peers.new <<'%s'" % SENTINEL] + program.split('\n') +
            [SENTINEL, 'chmod 700 /usr/local/sbin/kit-vpn-peers.new', 'mv /usr/local/sbin/kit-vpn-peers.new /usr/local/sbin/kit-vpn-peers',
             "/usr/local/sbin/kit-vpn-peers handle '{{ Request }}'"])}}],
    }


def _read(aws, *arguments):
    try:
        return aws('ssm', *arguments, '--name', NAME)
    except Exception:
        raise Stale('document_unreadable') from None


def inspect(aws):
    """`{'version', 'hash', 'content'}` of the live default version, or Stale('document_unreadable')."""
    described = _read(aws, 'describe-document', '--document-version', '$DEFAULT').get('Document', {})
    version, digest = str(described.get('DocumentVersion', '')), described.get('Hash', '')
    if not version.isdigit() or described.get('HashType') != 'Sha256' or len(digest) != 64:
        raise Stale('document_unreadable')
    got = _read(aws, 'get-document', '--document-version', version)
    text = got.get('Content', '')
    if str(got.get('DocumentVersion', '')) != version or not isinstance(text, str) or hashlib.sha256(text.encode()).hexdigest() != digest:
        raise Stale('document_unreadable')                                   # the default moved between the two reads, or the hash does not describe the content
    try:
        content = json.loads(text)
    except ValueError:
        raise Stale('document_unreadable') from None
    return {'version': version, 'hash': digest, 'content': content}


def verify(aws, expected=None):
    """The pin `{'version', 'hash'}` for a command, only when the live default is exactly what this commit expects."""
    expected = expected_content() if expected is None else expected
    live = inspect(aws)
    if live['content'] != expected:
        raise Stale('shared_base_stale', 'default version %s' % live['version'])
    return {'version': live['version'], 'hash': live['hash']}


def ensure(aws, expected=None):
    """Make a matching version the default when one exists, then verify. Returns the pin and whether the default was promoted."""
    expected = expected_content() if expected is None else expected
    try:
        return dict(verify(aws, expected), promoted=False)
    except Stale as stale:
        if stale.code != 'shared_base_stale':
            raise
    listed = _read(aws, 'list-document-versions').get('DocumentVersions', [])
    numbers = sorted((int(row['DocumentVersion']) for row in listed if str(row.get('DocumentVersion', '')).isdigit()), reverse=True)
    for number in numbers:
        try:
            got = _read(aws, 'get-document', '--document-version', str(number))
            matches = json.loads(got.get('Content', '')) == expected
        except (Stale, ValueError):
            continue
        if matches:
            try:
                aws('ssm', 'update-document-default-version', '--name', NAME, '--document-version', str(number))
            except Exception:
                raise Stale('document_unreadable') from None
            return dict(verify(aws, expected), promoted=True)
    raise Stale('shared_base_stale', 'no version matches this commit')


def stale_message(detail=''):
    return ('The VPN gateway document %s does not match this commit%s. The shared base needs its document updated: run Deploy, or the personal VPN '
            'access workflow (add or replace), which reconcile it, and then try again. Nothing was changed.' % (NAME, ' (%s)' % detail if detail else ''))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('verify', 'ensure', 'check'))
    parser.add_argument('--region', required=True)
    args = parser.parse_args(argv)
    from vpn_access import aws_cli                                              # one AWS caller for every SSM read in the kit
    aws = aws_cli(args.region)
    if args.mode == 'check':                                                    # a look that never fails: is the default already right, so no change need be queued
        try:
            result, current = verify(aws), True
        except Stale as stale:
            result, current = {}, False
            print('The live default is not yet this commit\'s document (%s); it will be reconciled.' % stale.code)
        else:
            print('SandboxKit-VpnPeers default version %s already matches this commit.' % result['version'])
        output = os.environ.get('GITHUB_OUTPUT')
        if output:
            with open(output, 'a', encoding='utf-8') as stream:
                stream.write('current=%s\n' % str(current).lower())
                if current:
                    stream.write('version=%s\nhash=%s\n' % (result['version'], result['hash']))
        return 0
    try:
        result = (ensure if args.mode == 'ensure' else verify)(aws)
    except Stale as stale:
        print('::error title=%s::%s' % (stale.code, stale_message(stale.detail) if stale.code == 'shared_base_stale' else CODES[stale.code]))
        return 1
    print('SandboxKit-VpnPeers default version %s matches this commit%s.' % (result['version'], ' (promoted)' if result.get('promoted') else ''))
    output = os.environ.get('GITHUB_OUTPUT')
    if output:
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write('version=%s\nhash=%s\n' % (result['version'], result['hash']))
    return 0


if __name__ == '__main__':
    sys.path.insert(0, str(KIT / 'scripts/operations'))
    sys.exit(main())
