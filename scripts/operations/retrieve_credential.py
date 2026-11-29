#!/usr/bin/env python3
"""Let an authorized person fetch a generated website sign-in of a running chain, to a file, never to the screen or a log. `--site` chooses which (default: the
Keycloak admin console); `--list` shows the sites that have a generated sign-in and where it is kept, without reading anything.

Run it on your own machine with your own AWS identity (the registered store-reader role; the protected store enforces who may read). It reads the chain generation's retained
credential bundle exactly as the browser journey does, writes `username`, `password` and the sign-in address to a NEW file you name (mode 0600, never overwritten) and prints
only where it wrote and how long the password is. Nothing in its output, its errors or its exit path contains the password. Open the file, use it, delete it.
"""
import argparse
import json
import os
from pathlib import Path
import sys

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'scripts/operations'))

PRIVATE = KIT / 'private'


import site_catalog


class Refused(RuntimeError):
    """A fixed message; never a value read from the store."""


def checked_output(path):
    target = Path(path).expanduser().resolve()
    inside = KIT == target or KIT in target.parents
    if inside and PRIVATE not in target.parents:
        raise Refused('Refused: the output file is inside the repository outside private/, where it could be committed')
    if target.exists() or target.is_symlink():
        raise Refused('Refused: the output file already exists; name a new file')
    if not target.parent.is_dir():
        raise Refused('Refused: the output folder does not exist')
    return target


def listing(environment, config=None):
    """The sites of this environment that have a generated sign-in: names and places only, nothing is read."""
    import kit_environments as ke
    env = ke.environment(environment, config or ke.load())
    return [{'site': s['key'], 'name': s['name'], 'url': site_catalog.address(s, env['domain']),
             'object': 'environments/%s/generations/<active-generation>/generated-secrets/runner-inputs' % environment} for s in site_catalog.for_profile(env['profile']) if s['password']]


def retrieve(environment, chain_id, output, *, reader=None, config=None, site='iam', bundle_reader=None):
    """Write the credential file and return the summary that is safe to print."""
    import kit_environments as ke
    import small_vpn_journey as journey
    config = config or ke.load()
    target = checked_output(output)
    env = ke.environment(environment, config)
    domain = env['domain']
    chosen = next((s for s in site_catalog.for_profile(env['profile']) if s['key'] == site and s['password']), None)
    if chosen is None:
        raise Refused('No generated sign-in for site %r in this environment; use --list' % site)
    try:
        if site == 'iam':
            _, password = (reader or journey.read_chain_credentials)(environment, chain_id, config=config)
            user = 'admin'
        else:
            _, bundle = (bundle_reader or journey.read_chain_bundle)(environment, chain_id, config=config)
            user, password = site_catalog.sign_in(chosen, bundle)
    except Exception as failure:
        raise Refused('Could not read the credential: %s (check your AWS identity, the chain id and that MOSIP is verified)' % type(failure).__name__) from None
    url = 'https://iam.%s/auth/admin/master/console/' % domain if site == 'iam' else site_catalog.address(chosen, domain) or ''
    descriptor = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
        stream.write('url=%s\nusername=%s\npassword=%s\n' % (url, user, password))
    summary = {'written': str(target), 'mode': '0600', 'password_length': len(password), 'url': url, 'environment': environment, 'chain_id': chain_id, 'site': site}
    if site != 'minio':                       # MinIO's user name is generated too; it stays in the file
        summary['username'] = user
    return summary


def main(argv=None, reader=None, bundle_reader=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id')
    parser.add_argument('--output', help='a NEW file; outside the repository, or under private/')
    parser.add_argument('--site', default='iam', help='which website sign-in (see --list)')
    parser.add_argument('--list', action='store_true', help='show the sites with a generated sign-in and where it is kept; reads nothing')
    args = parser.parse_args(argv)
    os.umask(0o077)
    if args.list:
        print(json.dumps(listing(args.environment), sort_keys=True, indent=1))
        return 0
    if not args.chain_id or not args.output:
        parser.error('--chain-id and --output are required to retrieve a credential')
    try:
        summary = retrieve(args.environment, args.chain_id, args.output, reader=reader, site=args.site, bundle_reader=bundle_reader)
    except Refused as refusal:
        print(str(refusal), file=sys.stderr)
        return 2
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
