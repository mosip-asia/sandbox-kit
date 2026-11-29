#!/usr/bin/env python3
"""Put every chart package the locks pin, and the pinned foundation archives (Helm, RKE2, the NFS driver chart), where the tests and Terraform tests look: download the ones `upstream-lock.json`, `terraform/esignet-lock.json` and the observation record name,
copy the ones the repository carries under `terraform/upstream/charts/`, and verify each digest.

  fetch_locked_charts.py [--output private/upstream-artifacts]

Public packages only, over HTTPS, from the URLs in the lock; no credential. A file whose digest differs is not kept and the run fails. Files already present
with the right digest are not fetched again. This is for checks: a deployment fills its own protected artifact cache."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import urllib.request

KIT = Path(__file__).resolve().parents[2]
PACKAGES = ('.tgz', '.tar.gz')
LOCKS = ('upstream-lock.json', 'terraform/esignet-lock.json', 'terraform/upstream/observation-artifacts.json')
CARRIED = 'terraform/upstream/charts'
SECTIONS = ('charts', 'foundation_artifacts')


def locked_charts(lock):
    """{cache file name: (url, sha256)} for every pinned package in the lock's chart and foundation sections."""
    found = {}

    def visit(node):
        if isinstance(node, dict):
            url, digest, name = node.get('url'), node.get('sha256'), node.get('cache_filename')
            if isinstance(url, str) and url.startswith('https://') and url.endswith(PACKAGES) and isinstance(digest, str) and len(digest) == 64:
                found[name or digest + '.tgz'] = (url, digest)
            for value in node.values():
                visit(value)
        elif isinstance(node, list):
            for value in node:
                visit(value)
    for section in SECTIONS:
        visit(lock.get(section, {}))
    return found


def copy_carried(folder, output):
    """(copied, failed names) for the repository's own chart packages, each named by its digest."""
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    copied, failed = 0, []
    for source in sorted(Path(folder).glob('*.tgz')):
        data = source.read_bytes()
        if hashlib.sha256(data).hexdigest() != source.stem:
            failed.append('%s (digest differs from its name)' % source.name)
            continue
        partial = output / (source.name + '.partial')
        partial.unlink(missing_ok=True)
        partial.write_bytes(data)
        os.replace(partial, output / source.name)
        copied += 1
    return copied, failed


def fetch(charts, output, *, opener=urllib.request.urlopen, attempts=3, sleep=time.sleep):
    """(present, downloaded, failed names)."""
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    present = downloaded = 0
    failed = []
    for name, (url, digest) in sorted(charts.items()):
        if Path(name).name != name:
            raise ValueError('A cache file name must be a plain name: %r' % name)
        target = output / name
        if target.is_file() and hashlib.sha256(target.read_bytes()).hexdigest() == digest:
            present += 1
            continue
        for attempt in range(attempts):
            try:
                with opener(urllib.request.Request(url, headers={'User-Agent': 'sandbox-kit-checks'}), timeout=120) as response:
                    data = response.read()
                if hashlib.sha256(data).hexdigest() != digest:
                    raise ValueError('digest differs')
                partial = output / (name + '.partial')
                partial.unlink(missing_ok=True)
                partial.write_bytes(data)
                os.replace(partial, target)               # a whole verified file or none; a link at the target is replaced, not followed
                downloaded += 1
                break
            except Exception as error:
                if attempt + 1 == attempts:
                    target.unlink(missing_ok=True)            # a file with another digest is not left where the checks look
                    failed.append('%s (%s)' % (url.rsplit('/', 1)[-1], type(error).__name__))
                else:
                    sleep(2 * (attempt + 1))
    return present, downloaded, failed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--output', type=Path, default=KIT / 'private/upstream-artifacts')
    args = parser.parse_args(argv)
    charts = {}
    for lock in LOCKS:
        charts.update(locked_charts(json.loads((KIT / lock).read_bytes())))
    carried, failed = copy_carried(KIT / CARRIED, args.output)          # first: a chart the repository carries is not downloaded again
    present, downloaded, missing = fetch(charts, args.output)
    failed += missing
    print('Locked packages: %d; already present %d, downloaded %d; carried in the repository %d; failed %d' % (len(charts), present, downloaded, carried, len(failed)))
    for row in failed:
        print('not fetched: ' + row, file=sys.stderr)
    return 1 if failed or not charts else 0


if __name__ == '__main__':
    raise SystemExit(main())
