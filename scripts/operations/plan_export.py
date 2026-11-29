#!/usr/bin/env python3
"""Export one retained plan's JSON for the owner to inspect, after checking it against its recorded digest.

The machines-layer plans (`capacity`, `teardown`) hold resource addresses, VPC and subnet ids and a public key, no
secrets, and are exported as they are. Cluster-layer plans (`platform`, `mosip`) carry Helm values and credentials, so
they are exported only as a redacted outline: every resource address, type and action, with sensitive and secret-looking
values replaced. The binary plan is never exported. Any export is refused if it still contains key material.
"""
import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_stage_interface
import kit_environments as ke

MACHINES = ('capacity', 'teardown')
CLUSTER = ('platform', 'mosip')
EXPORTABLE = MACHINES + CLUSTER
SECRET_NAME = re.compile(r'pass|secret|token|key|cred|cert|kubeconfig|^values$|^set$|set_sensitive|set_list|^data$|^binary_data$', re.I)
SECRET = re.compile(rb'PRIVATE KEY|aws_secret_access_key|AKIA[0-9A-Z]{16}|password"\s*:\s*"(?!\(redacted\)|\(sensitive\))[^"]{8,}')


def _mask(value, sensitive):
    """Replace every value Terraform marked sensitive."""
    if sensitive is True:
        return '(sensitive)'
    if isinstance(value, dict) and isinstance(sensitive, dict):
        return {k: _mask(v, sensitive.get(k, False)) for k, v in value.items()}
    if isinstance(value, list) and isinstance(sensitive, list):
        return [_mask(v, sensitive[i] if i < len(sensitive) else False) for i, v in enumerate(value)]
    return value


def _scrub(value):
    """Replace values under secret-looking names; keep structure so the outline stays readable."""
    if isinstance(value, dict):
        return {k: ('(redacted)' if SECRET_NAME.search(k) and not isinstance(v, (bool, int, float, type(None))) else _scrub(v))
                for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub(v) for v in value]
    return value


def outline(plan):
    """A readable outline of a cluster-layer plan: addresses, types, actions and non-secret attributes only."""
    changes = []
    for row in plan.get('resource_changes') or []:
        change = row.get('change') or {}
        changes.append({'address': row.get('address'), 'mode': row.get('mode'), 'type': row.get('type'),
                        'name': row.get('name'), 'provider_name': row.get('provider_name'),
                        'change': {'actions': change.get('actions'),
                                   'before': _scrub(_mask(change.get('before'), change.get('before_sensitive'))),
                                   'after': _scrub(_mask(change.get('after'), change.get('after_sensitive')))}})
    return {'format_version': plan.get('format_version'), 'terraform_version': plan.get('terraform_version'),
            'outline_only': True, 'resource_changes': changes}


def export(environment, chain_id, stage, attempt, destination, *, store):
    if stage not in EXPORTABLE:
        raise ValueError('Only the capacity and teardown plans can be exported')
    prefix = chain_stage_interface.evidence_prefix(environment, chain_id, stage, 'plan', attempt)
    args = {'Bucket': store.bucket, 'ExpectedBucketOwner': store.account_id}

    def get(name):
        stream = store.client.get_object(**args, Key=prefix + name)['Body']
        try:
            return stream.read(1024 * 1024 * 1024)
        finally:
            if hasattr(stream, 'close'):
                stream.close()
    manifest = json.loads(get('plan-evidence.json'))
    data = get('prepared-plan.json')
    entry = manifest['files']['prepared-plan.json']
    if hashlib.sha256(data).hexdigest() != entry['sha256'] or len(data) != entry['bytes']:
        raise ValueError('The retained plan differs from its recorded digest')
    suffix = 'plan'
    if stage in CLUSTER:
        data = json.dumps(outline(json.loads(data)), indent=1).encode()
        suffix = 'plan-outline'
    if SECRET.search(data):
        raise ValueError('The plan JSON appears to contain secret material and is not exported')
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    target = destination / ('%s-%s-attempt-%d-%s.json' % (chain_id, stage, attempt, suffix))
    target.write_bytes(data)
    return {'file': target.name, 'sha256': entry['sha256'], 'bytes': len(data)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--stage', required=True, choices=EXPORTABLE)
    parser.add_argument('--attempt', type=int, required=True)
    parser.add_argument('--destination', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = export(args.environment, args.chain_id, args.stage, args.attempt, args.destination,
                        store=dispatch.authorization_store(args.environment, ke.load()))
    except Exception as exc:
        parser.error('Plan export refused (%s: %s)' % (type(exc).__name__, str(exc)[:160]))
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
