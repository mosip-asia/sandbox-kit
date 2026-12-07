#!/usr/bin/env python3
"""Bind a VPN-side public-entry check to the retained Main support inventory."""
import argparse
import json
import socket
import subprocess
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))


def support(environment, chain_id, *, config=None, store=None):
    import chain_authorization_dispatch as dispatch
    import chain_stage_output
    import chain_state_store
    import kit_environments as ke
    import public_entry_access
    config = config or ke.load()
    selected = ke.environment(environment, config)
    if selected['profile'] not in ('rdi-reference', 'hackathon') or set(selected['public_applications']) != {'register-id', 'iam'}:
        raise ValueError('The private public-entry probe requires the selected register-id and iam applications')
    store = store or dispatch.authorization_store(environment, config)
    chain = chain_state_store.ChainStateStore(store.client, store.bucket, store.account_id, store.kms_key_arn, environment, chain_id,
                                               storage_protection_verifier=store.storage_protection_verifier)
    state = chain.read()[0]
    attempts = state['stages'].get('capacity', [])
    if not attempts or attempts[-1][-1] not in ('applied', 'verified'):
        raise ValueError('The retained capacity inventory is unavailable')
    raw = chain_stage_output.read(environment, chain_id, 'capacity', 'deploy', len(attempts), 'foundation-inventory.json', store=store)
    inventory = json.loads(raw)
    main = public_entry_access.support_host(inventory, environment)['support_ip']
    if selected['profile'] != 'rdi-reference':
        return selected['domain'], main, None   # the hackathon profile has no observation support host
    import reference_cluster
    hosts = reference_cluster.verify_inventory(inventory)
    observ = hosts[ke.host_name(environment, 'observ', 'support')]['private_ip']
    return selected['domain'], main, observ


def verify_services(domain, main, observ, *, resolve=socket.getaddrinfo, request=None):
    from public_entry_verify import _private_https_status
    request = request or _private_https_status
    if observ is None:
        return {'private_services_checked': 0}
    for label, address in (('kibana', main), ('kafka', main), ('rancher', observ)):
        host = label + '.' + domain
        addresses = {row[4][0] for row in resolve(host, 443, type=socket.SOCK_STREAM)}
        if addresses != {address}:
            raise ValueError('A private service does not resolve to its reviewed support host')
        if request(host, address, '/') not in (200, 301, 302, 303, 307, 308, 401, 403):
            raise ValueError('A private service did not respond through its reviewed HTTPS entry')
    return {'private_services_checked': 3}


def verify(domain, address, observ, *, run=subprocess.run, private_check=None, service_check=None):
    from public_entry_verify import verify_private_client
    interfaces = run(['sudo', '-n', 'wg', 'show', 'interfaces'], capture_output=True, text=True, timeout=15, check=True).stdout.split()
    for host in [h for h in (address, observ) if h]:
        routes = json.loads(run(['ip', '-j', 'route', 'get', host], capture_output=True, text=True, timeout=15, check=True).stdout)
        if len(routes) != 1 or not routes[0].get('dev') or routes[0]['dev'] not in interfaces:
            raise ValueError('The private entry does not use the VPN interface')
    return {**(private_check or verify_private_client)(domain, address),
            **(service_check or verify_services)(domain, address, observ)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--mode', required=True, choices=('hosts', 'verify'))
    args = parser.parse_args()
    domain, address, observ = support(args.environment, args.chain_id)
    if args.mode == 'hosts':
        print('%s register.%s iam.%s # sandbox-kit-public-entry' % (address, domain, domain))
    else:
        print(json.dumps(verify(domain, address, observ), sort_keys=True))


if __name__ == '__main__':
    main()
