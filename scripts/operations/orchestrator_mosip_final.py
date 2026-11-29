#!/usr/bin/env python3
"""Pick the MOSIP pass whose apply succeeded, so verification binds to that pass's own review and attempt.

Input is the orchestrator `needs` context. The initial pass is `mosip_*`; recovery pass k is `mosip_*_rk` (k = 1..4).
Exactly the digests the pass produced are returned; nothing is derived, replayed or guessed.
"""
import argparse
import json
import os
import re
import sys

SHA = re.compile(r'[0-9a-f]{64}\Z')
PASSES = (('', 0), ('_r1', 1), ('_r2', 2), ('_r3', 3), ('_r4', 4))


def pick(needs):
    chosen = None
    for suffix, number in PASSES:
        apply = needs.get('mosip_apply' + suffix) or {}
        if apply.get('result') == 'success':
            chosen = (suffix, number)
    if chosen is None:
        raise ValueError('No MOSIP apply succeeded')
    suffix, number = chosen
    review = (needs.get('mosip_review' + suffix) or {}).get('outputs') or {}
    attempt = review.get('attempt', '')
    # The initial pass of a run is attempt `base` (1 on a fresh chain, the next unused number on a held one that already has MOSIP attempts); recovery pass k is base + k.
    base = ((needs.get('mosip_review') or {}).get('outputs') or {}).get('attempt', '')
    if (not re.fullmatch(r'[1-9][0-9]{0,2}', attempt) or not re.fullmatch(r'[1-9][0-9]{0,2}', base) or int(attempt) != int(base) + number):
        raise ValueError('The succeeded pass does not carry its own attempt number')
    if not SHA.fullmatch(review.get('review_sha256', '')) or not SHA.fullmatch(review.get('bundle_sha256', '')):
        raise ValueError('The succeeded pass does not carry its review digests')
    return {'attempt': attempt, 'review_sha256': review['review_sha256'], 'bundle_sha256': review['bundle_sha256'],
            'recovery_passes': str(number)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True)
    args = parser.parse_args(argv)
    try:
        result = pick(json.loads(os.environ['NEEDS_JSON']))
    except (KeyError, ValueError) as error:
        sys.exit('MOSIP final selection refused: ' + str(error))
    with open(args.output, 'a', encoding='utf-8') as stream:
        stream.write(''.join('%s=%s\n' % item for item in sorted(result.items())))
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
