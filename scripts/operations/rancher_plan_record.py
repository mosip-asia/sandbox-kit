#!/usr/bin/env python3
"""Record the reviewed Rancher bundle as the stage's "plan", so the existing chain gate applies to it unchanged.

Rancher is installed through its API by the first-run adapter; there is no Terraform plan. The gate still requires a
planned attempt whose saved plan digest it binds into the single-use execution record before any mutation. This writes
an explicit empty plan, never a pretended one: `prepared.tfplan` is a fixed marker naming the review it belongs to,
`prepared-plan.json` states that no Terraform plan exists and lists no changes, and the proposed review carries their
digests. The apply side restores and verifies them exactly as it does a real plan, so nothing in the gate is relaxed:
changing the bundle changes the review digest, and the marker no longer matches.
"""
import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

MARKER = b'sandbox-kit rancher: no terraform plan exists for this stage; bound to review '
FILES = ('prepared.tfplan', 'prepared-plan.json', 'proposed-stage.json')


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def write(review_path, work):
    """Write the three evidence files for the review at `review_path` into `work`; returns their digests."""
    raw = Path(review_path).read_bytes()
    review = json.loads(raw)
    if tuple(review.get('stages', {})) != ('rancher',):
        raise ValueError('Only a Rancher-only review can be recorded this way')
    stage = review['stages']['rancher']
    if stage.get('approved') is not False or stage.get('capacity_apply_allowed') is not False:
        raise ValueError('The Rancher review must be unapproved and must not allow capacity changes')
    if any(key in stage for key in ('plan_path', 'plan_sha256', 'plan_json_sha256')):
        raise ValueError('The Rancher review already carries plan fields')
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True, mode=0o700)
    binary = MARKER + _sha(raw).encode() + b'\n'
    document = (json.dumps({'no_terraform_plan': True, 'stage': 'rancher', 'resource_changes': [],
                            'review_sha256': _sha(raw)}, sort_keys=True) + '\n').encode()
    proposed = json.loads(raw)
    proposed['stages']['rancher'].update(plan_path=str(work / 'prepared.tfplan'), plan_sha256=_sha(binary),
                                         plan_json_sha256=_sha(document))
    body = (json.dumps(proposed, indent=2) + '\n').encode()
    for name, data in (('prepared.tfplan', binary), ('prepared-plan.json', document), ('proposed-stage.json', body)):
        target = work / name
        fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
    return {'plan_sha256': _sha(binary), 'review_sha256': _sha(body)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--review', type=Path, required=True, help='the restored Rancher stage.json')
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        print(json.dumps(write(args.review, args.work), sort_keys=True))
    except (ValueError, OSError, KeyError) as error:
        parser.error('Rancher plan record failed closed (%s)' % str(error)[:120])


if __name__ == '__main__':
    main()
