#!/usr/bin/env python3
"""Read-only: is the environment guard (or any of its Terraform state locks) present right now?

Lists the exact objects with the environment's own role, so a failed or incomplete listing is an ERROR (exit 3), never an answer of 'absent'. Exit 0 and
`clean: true` only when every listing succeeded and none of the objects exists; exit 2 when one is present. It changes nothing."""
import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
from kit_environments import identifiers

LAYERS = ('machines', 'platform', 'mosip')


def keys_for(environment):
    names = identifiers(environment)
    return [('guard', names['guard_key'])] + [('lock:' + layer, '%s/%s/terraform.tfstate.tflock' % (names['state_prefix'], layer)) for layer in LAYERS]


def present(bucket, key, run=subprocess.run):
    """True when exactly this key is in the bucket. Raises on any failure of the listing, a truncated listing included."""
    result = run(['aws', 's3api', 'list-objects-v2', '--bucket', bucket, '--prefix', key, '--max-items', '50', '--output', 'json'], capture_output=True, text=True, timeout=60)
    if result.returncode != 0:
        raise RuntimeError('listing_failed')
    page = json.loads(result.stdout or '{}')
    if page.get('NextToken'):
        raise RuntimeError('listing_incomplete')
    return any(row.get('Key') == key for row in page.get('Contents') or [])


def check(environment, bucket, run=subprocess.run):
    report = {'environment': environment, 'checked': {}, 'errors': []}
    for label, key in keys_for(environment):
        try:
            report['checked'][label] = present(bucket, key, run)
        except Exception as error:
            report['checked'][label] = None
            report['errors'].append('%s:%s' % (label, error))
    report['clean'] = not report['errors'] and not any(report['checked'].values())
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--bucket', required=True)
    args = parser.parse_args(argv)
    report = check(args.environment, args.bucket)
    print(json.dumps(report, indent=1, sort_keys=True))
    if report['errors']:
        return 3
    return 0 if report['clean'] else 2


if __name__ == '__main__':
    sys.exit(main())
