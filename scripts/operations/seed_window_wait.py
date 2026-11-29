#!/usr/bin/env python3
"""Wait until the platform's first initialization receipt is old enough for the MOSIP masterdata window.

`review_preparation.masterdata_window` refuses a review whose schema-seed window ends after now, and that window ends ten
minutes after the receipt was written. The reference flow reviews MOSIP right after the platform stage, so this waits the
remaining time (bounded) before the review is built. It reads one retained object's time and sleeps; it changes nothing.
"""
import argparse
import datetime as dt
import os
import sys
import time
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(KIT / 'scripts/operations'), str(KIT / 'scripts/implementation')]

WINDOW = dt.timedelta(minutes=10)
MARGIN = dt.timedelta(seconds=60)
LIMIT = dt.timedelta(minutes=20)    # a receipt that would need longer than this is not the one this chain just wrote


def remaining(written, now):
    return max(dt.timedelta(0), written + WINDOW + MARGIN - now)


def wait(written, *, now=None, sleep=time.sleep):
    now = now or dt.datetime.now(dt.timezone.utc)
    if written.tzinfo is None or now.tzinfo is None:
        raise ValueError('Times must carry a zone')
    if written > now + dt.timedelta(minutes=5):
        raise ValueError('The initialization receipt is dated in the future')
    needed = remaining(written, now)
    if needed > LIMIT:
        raise ValueError('The initialization receipt would need an unreasonable wait')
    if needed:
        sleep(needed.total_seconds())
    return needed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--platform-attempt', type=int, required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    import chain_authorization_dispatch as dispatch
    import chain_stage_output
    import kit_environments as ke
    try:
        store = dispatch.authorization_store(args.environment, ke.load())
        written = chain_stage_output.modified(args.environment, args.chain_id, 'platform', 'deploy', args.platform_attempt,
                                              'platform-first-initialization.json', store=store)
        waited = wait(written)
    except Exception as error:
        parser.error('Seed window wait failed closed (%s: %s)' % (type(error).__name__, str(error)[:120]))
    print('waited %d seconds' % waited.total_seconds())


if __name__ == '__main__':
    main()
