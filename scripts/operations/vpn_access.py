#!/usr/bin/env python3
"""Give a person VPN access to one environment's websites, from GitHub Actions, using only the public key they made on their own device.

Runs on the workflow runner with the environment's role. It derives what the peer may reach from the registered environment (its web hosts, TCP 443, nothing else),
asks the shared gateway through the `SandboxKit-VpnPeers` SSM document to register, replace, revoke or list peers (`vpn_gateway_peers.py` does the work there), and
writes the settings the person needs. No private key is received, generated or printed: the person adds their own on their device.
"""
import argparse
import base64
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import time

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import kit_environments as ke
import kit_machines
import vpn_document
import vpn_gateway_peers as gateway

DOCUMENT = 'SandboxKit-VpnPeers'
WEB_ROLES = frozenset({'nginx', 'observ-nginx'})
WAIT_SECONDS, POLL_SECONDS = 150, 3
MESSAGES = {
    'configuration': 'The environment, repository or branch differs from the registered configuration.',
    'environment_not_deployed': 'The environment\'s web hosts were not all found. Deploy it first (a paused environment keeps its hosts).',
    'gateway_not_found': 'The shared WireGuard gateway was not found running.',
    'gateway_unreachable': 'The gateway command did not finish. The shared VPN gateway is stopped while no environment is deployed (deploy one, or run Sandbox Kit shared VPN gateway control with action start), or the shared base lacks the SandboxKit-VpnPeers document, or bootstrap does not grant this role.',
    'gateway_answer': 'The gateway gave no readable answer.',
    'invalid_request': 'The request is not valid.',
    'invalid_person': 'person must be 1 to 32 lowercase letters, digits or hyphens.',
    'invalid_device': 'device must be 1 to 32 lowercase letters, digits or hyphens.',
    'invalid_public_key': 'public_key must be a WireGuard PUBLIC key (44 characters ending in =).',
    'invalid_hours': 'hours must be a whole number from 1 to %d.' % gateway.MAX_HOURS,
    'invalid_scope': 'The access scope derived for the environment is not acceptable.',
    'public_key_in_use': 'That public key already belongs to another peer. Create a new keypair on the device.',
    'device_exists_use_replace': 'This person and device already have another key. Use the operation replace.',
    'no_such_device': 'No peer is registered for this person and device in this environment.',
    'replacement_needs_a_new_key': 'replace needs a new public key; to extend the same key use add.',
    'no_free_address': 'No free VPN address is left. Revoke unused peers.',
    'too_many_peers': 'The peer limit is reached. Revoke unused peers.',
    'apply_failed': 'The gateway could not apply the change; the previous state was restored.',
    'apply_failed_restore_incomplete': 'The gateway could not apply the change or fully restore at once; its timer repeats the restore within a minute. List the peers.',
    'revoked_but_not_yet_applied': 'The removal is recorded; the gateway could not apply it at once and repeats it within a minute. List the peers.',
    'registry_unreadable': 'The gateway\'s peer registry is unreadable; it was left unchanged.',
    'gateway_error': 'The gateway could not complete the request.',
    'shared_base_stale': vpn_document.stale_message(),
}


class AccessRefused(ValueError):
    def __init__(self, code):
        super().__init__(MESSAGES.get(code, code))
        self.code = code


def web_host_names(environment, config):
    """The hosts that serve this environment's websites: every machine whose role includes the web server. RDI has a main and an observation one."""
    env = ke.environment(environment, config)
    names = []
    for group, row in sorted(kit_machines.environment_vms(env['profile'], env['size']).items()):
        if WEB_ROLES & set(row['roles']):
            names += ['%s-%s-%d' % (environment, group, number) for number in range(1, int(row['count']) + 1)]
    return names


def aws_cli(region, run=subprocess.run):
    def call(*arguments):
        done = run(['aws', '--no-cli-pager', '--region', region, *arguments, '--output', 'json'], capture_output=True, text=True, timeout=120)
        if done.returncode:
            error = RuntimeError('aws %s %s failed' % arguments[:2])
            error.detail = done.stderr
            raise error
        return json.loads(done.stdout or '{}')
    return call


def instances(aws, *filters):
    found = aws('ec2', 'describe-instances', '--filters', *filters, 'Name=instance-state-name,Values=pending,running,stopping,stopped')
    return [row for reservation in found.get('Reservations', []) for row in reservation['Instances']]


def destinations(environment, config, aws):
    """The private addresses of the environment's web hosts. All must be present exactly once; a partial environment gives no access."""
    wanted = web_host_names(environment, config)
    rows = instances(aws, 'Name=tag:KitEnvironment,Values=' + environment)
    found = {}
    for row in rows:
        name = {tag['Key']: tag['Value'] for tag in row.get('Tags', [])}.get('Name')
        if name in wanted:
            if name in found:
                raise AccessRefused('environment_not_deployed')
            found[name] = row['PrivateIpAddress']
    if not wanted or set(found) != set(wanted):
        raise AccessRefused('environment_not_deployed')
    return [found[name] for name in wanted]


def gateway_host(config, aws):
    base = ke.shared_identifiers(config)['id']
    rows = [row for row in instances(aws, 'Name=tag:KitRole,Values=wireguard', 'Name=tag:KitSharedBase,Values=' + base)
            if row['State']['Name'] == 'running' and row.get('PublicIpAddress')]
    if len(rows) != 1:
        raise AccessRefused('gateway_not_found')
    return rows[0]['InstanceId'], rows[0]['PublicIpAddress']


def document_pin(version, digest):
    """`{'version', 'hash'}` from the reconcile job, or None when it is missing or malformed (a request that changes a peer then refuses)."""
    version, digest = str(version or ''), str(digest or '')
    if version.isdigit() and len(digest) == 64 and all(c in '0123456789abcdef' for c in digest):
        return {'version': version, 'hash': digest}
    return None


def ask_gateway(instance, request, aws, *, sleep=time.sleep, document=None):
    """Send one request through the SSM document and return the gateway's one-line JSON answer.
    With `document` the command names that exact version and hash, so AWS refuses to run any other content."""
    encoded = base64.b64encode(json.dumps(request, sort_keys=True, separators=(',', ':')).encode()).decode()
    pin = ['--document-version', document['version'], '--document-hash', document['hash'], '--document-hash-type', 'Sha256'] if document else []
    try:
        command = aws('ssm', 'send-command', '--document-name', DOCUMENT, *pin, '--instance-ids', instance, '--parameters', json.dumps({'Request': [encoded]}),
                      '--comment', 'Sandbox Kit VPN %s %s' % (request['action'], request['environment']))['Command']['CommandId']
    except Exception as error:
        if document and any(word in str(getattr(error, 'detail', '')).lower() for word in ('hash', 'document version', 'invaliddocumentversion')):
            raise AccessRefused('shared_base_stale') from None                      # the verified version is no longer the one AWS holds
        raise AccessRefused('gateway_unreachable') from None
    for _ in range(WAIT_SECONDS // POLL_SECONDS):
        sleep(POLL_SECONDS)
        try:
            result = aws('ssm', 'get-command-invocation', '--command-id', command, '--instance-id', instance)
        except Exception as error:
            if 'InvocationDoesNotExist' in str(getattr(error, 'detail', '')):
                continue
            raise AccessRefused('gateway_unreachable') from None
        if result.get('Status') in ('Pending', 'InProgress', 'Delayed'):
            continue
        lines = [line for line in result.get('StandardOutputContent', '').splitlines() if line.startswith('{')]
        if not lines:
            raise AccessRefused('gateway_answer')
        answer = json.loads(lines[-1])
        if answer.get('ok') is not True:
            raise AccessRefused(answer.get('code', 'gateway_error'))
        return answer
    raise AccessRefused('gateway_unreachable')


def client_settings(answer, endpoint, config):
    network = config['network']
    return '\n'.join(['[Interface]',
                      '# PrivateKey = keep the one your device generated; never paste it anywhere else',
                      'Address = %s/32' % answer['address'],
                      'MTU = %d' % network['mtu'],
                      '',
                      '[Peer]',
                      'PublicKey = %s' % answer['server_public_key'],
                      'Endpoint = %s:%d' % (endpoint, network['udp_port']),
                      'AllowedIPs = %s' % ', '.join(host + '/32' for host in answer['destinations']),
                      'PersistentKeepalive = 25'])


def summary(answer, environment, config, endpoint=None):
    action = answer['action']
    lines = ['## VPN access: %s %s' % (action, environment), '']
    if action in ('add', 'replace'):
        domain = ke.environment(environment, config)['domain']
        lines += ['Peer for **%s**, device **%s**: %s.' % (answer['person'], answer['device'],
                  'new key in place of the old one' if answer['replaced'] else 'renewed' if answer['renewed'] else 'registered'),
                  'Expires **%s** (UTC). Run `add` again with the same key to extend it, or `revoke` to end it now.' % answer['expires_at'], '',
                  'In the WireGuard app choose **Add empty tunnel** (or edit the tunnel whose key you submitted), keep its `PrivateKey` line and add the rest:', '',
                  '```ini', client_settings(answer, endpoint, config), '```', '',
                  'This reaches only the web hosts of `%s` on TCP 443.' % environment,
                  'The settings are not secret on their own: they work only with the private key on your device.']
        if answer.get('private_web_address'):
            lines += ['', 'For private access to Register and IAM, add these two entries to the device hosts file. The VPN routes HTTPS to the Main support host but does not route DNS queries to a VPC resolver:', '',
                      '```text', '%s register.%s iam.%s' % (answer['private_web_address'], domain, domain), '```', '',
                      'Without these entries, those names resolve to the public listener when published; the IAM admin console and other private routes will not be available there.',
                      'Use this only while connected to this environment’s VPN. Remove the entries when the Main support address changes or the device no longer uses this VPN.']
        else:
            lines += ['Site names under `%s` resolve through public DNS to private addresses. A resolver may block private answers.' % domain]
    elif action == 'list':
        lines += ['| Person | Device | Address | Expires (UTC) | Requested by |', '| --- | --- | --- | --- | --- |']
        lines += ['| %(person)s | %(device)s | %(address)s | %(expires_at)s | %(requested_by)s |' % row for row in answer['peers']] or ['| none | | | | |']
    else:
        lines += ['Removed %d peer(s).' % len(answer['revoked'])]
        lines += ['- %(person)s, %(device)s (%(address)s)' % row for row in answer['revoked']]
    if answer.get('expired_now'):
        lines += ['', '%d expired peer(s) were removed.' % answer['expired_now']]
    return '\n'.join(lines) + '\n'


def run(operation, environment, *, person='', device='', public_key='', hours='', requested_by='', config=None, aws=None, actions=None, sleep=time.sleep, document=None):
    """(answer, gateway public address). Every refusal happens before anything is sent to the gateway unless the gateway itself refuses.
    `document` is the verified version and hash of SandboxKit-VpnPeers: a request that registers or replaces a peer is refused without it."""
    config = config or ke.load()
    if (environment not in config.get('environments', {}) or ke.check(config, only_environment=environment) or
            (actions is not None and (actions.get('repository') != config['github']['repository'] or
                                      actions.get('ref') != 'refs/heads/' + config['github']['branch']))):
        raise AccessRefused('configuration')
    if operation not in gateway.ACTIONS:
        raise AccessRefused('invalid_request')
    request = {'action': operation, 'environment': environment}
    if operation in ('add', 'replace', 'revoke'):
        for name, value in (('person', person), ('device', device)):
            if not gateway.LABEL.fullmatch(value or ''):
                raise AccessRefused('invalid_' + name)
            request[name] = value
    if operation in ('add', 'replace'):
        if not gateway.valid_key((public_key or '').strip()):
            raise AccessRefused('invalid_public_key')
        if not hours:
            hours = config.get('access', {}).get('personal_vpn_expiry_hours', '')
        if not str(hours).isdigit() or not 1 <= int(hours) <= gateway.MAX_HOURS:
            raise AccessRefused('invalid_hours')
        request.update(public_key=public_key.strip(), hours=int(hours), vpn_cidr=config['network']['vpn_cidr'], ports=list(gateway.PORTS), requested_by=requested_by)
    aws = aws or aws_cli(config['aws']['region'])
    pin = None
    if operation in ('add', 'replace'):
        pin = document_pin((document or {}).get('version'), (document or {}).get('hash'))
        if pin is None:
            raise AccessRefused('shared_base_stale')                              # the document was not reconciled and verified for this request
        request['destinations'] = destinations(environment, config, aws)
    instance, endpoint = gateway_host(config, aws)
    answer = ask_gateway(instance, request, aws, sleep=sleep, document=pin)
    selection = config['environments'][environment].get('public_access', {}).get('applications', [])
    if operation in ('add', 'replace') and set(selection) == ke.PUBLIC_APPLICATIONS:
        names = web_host_names(environment, config)
        support = environment + '-main-support-1'
        if support not in names:
            raise AccessRefused('environment_not_deployed')
        address = ipaddress.IPv4Address(request['destinations'][names.index(support)])
        if str(address) not in answer['destinations']:
            raise AccessRefused('gateway_answer')
        answer['private_web_address'] = str(address)
    return answer, endpoint


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--operation', required=True)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--best-effort', action='store_true', help='report a failure as a warning and exit successfully (cleanup after a destroy)')
    args = parser.parse_args(argv)
    env = os.environ
    try:
        config = ke.load()
        answer, endpoint = run(args.operation, args.environment, person=env.get('KIT_PERSON', ''), device=env.get('KIT_DEVICE', ''),
                               public_key=env.get('KIT_PUBLIC_KEY', ''), hours=env.get('KIT_HOURS', ''), requested_by=env.get('GITHUB_ACTOR', ''), config=config,
                               actions={'repository': env.get('GITHUB_REPOSITORY'), 'ref': env.get('GITHUB_REF')},
                               document={'version': env.get('KIT_DOCUMENT_VERSION', ''), 'hash': env.get('KIT_DOCUMENT_HASH', '')})
        text = summary(answer, args.environment, config, endpoint)
    except Exception as failure:
        code = getattr(failure, 'code', 'gateway_error')
        message = 'VPN access %s was not completed (%s): %s' % (args.operation, code, MESSAGES.get(code, type(failure).__name__))
        if args.best_effort:
            print('::warning title=VPN peers not removed::%s Peers expire on their own; revoke them by hand if the addresses are reused.' % message)
            return 0
        print(message, file=sys.stderr)
        return 1
    print(text)
    path = env.get('GITHUB_STEP_SUMMARY')
    if path:
        with open(path, 'a', encoding='utf-8') as stream:
            stream.write(text)
    return 0


if __name__ == '__main__':
    sys.exit(main())
