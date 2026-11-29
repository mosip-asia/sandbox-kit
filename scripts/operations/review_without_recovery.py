#!/usr/bin/env python3
"""A read-only copy of an approved review without its recovery flags, for `inspect` and `verify` after a recovery pass.

`reference_stages.py` accepts a recovery flag only for the `recover` action, so the review a recovered MOSIP pass applied
cannot be handed to the read-only actions as it is. Nothing is relaxed there: this writes a separate file with exactly
the recovery flags removed and everything else (bundle digests, handoffs, approval, authorization) byte-identical, and
prints its digest. The copy is used only for actions that read the cluster; a recovery is still applied only from the
approved review the gate produced.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path

FLAGS = ('mosip_preinitialization_recovery', 'mosip_completion_recovery',
         'platform_preinitialization_recovery', 'platform_completion_recovery', 'observation_install_recovery', 'observation_preinitialization_recovery')


def derive(source, target):
    review = json.loads(Path(source).read_bytes())
    removed = []
    for name, stage in review.get('stages', {}).items():
        for flag in FLAGS:
            if flag in stage:
                removed.append(name + '.' + flag)
                del stage[flag]
    body = (json.dumps(review, indent=2) + '\n').encode()
    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(body)
    return {'sha256': hashlib.sha256(body).hexdigest(), 'removed': removed}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--review', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        print(json.dumps(derive(args.review, args.output), sort_keys=True))
    except (OSError, ValueError, KeyError) as error:
        parser.error('Could not derive the read-only review (%s)' % str(error)[:120])


if __name__ == '__main__':
    main()
