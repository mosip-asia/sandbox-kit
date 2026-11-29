#!/usr/bin/env python3
"""Retain/reverify the reviewed APT payload closure without installing packages.

Reads only the exact URI log bound by the lock and an independent artifact review.
No resolver, package manager, package script, AWS API or host operation is invoked.
The resulting file list is an input to a future reviewed Linux bootstrap adapter.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess
from urllib.parse import unquote, urlparse

from collect_os_packages import reviewed_locator


def sha(data):
    return hashlib.sha256(data).hexdigest()


def specification(lock_path, review_path, uri_log):
    raw = lock_path.read_bytes()
    lock = json.loads(raw)
    review = json.loads(review_path.read_bytes())
    if review['status'] != 'reviewed_linux_candidate' or review['os_package_lock_sha256'] != sha(raw):
        raise ValueError('Lock differs from independently reviewed collection')
    if lock['architecture'] != 'amd64' or lock['packages_installed'] or lock['aws_actions']:
        raise ValueError('Unexpected package platform or collection scope')
    log = uri_log.read_bytes()
    if lock['commands'][1]['log'] != 'apt-1.log' or lock['commands'][1]['sha256'] != sha(log):
        raise ValueError('URI log differs from authenticated collection')
    uris = [shlex.split(line) for line in log.decode().splitlines() if line.startswith("'https://")]
    by_file = {row[1]: row for row in uris}
    if len(by_file) != len(uris) or set(by_file) != {row['filename'] for row in lock['packages']}:
        raise ValueError('URI/package membership differs')
    result = []
    for package in lock['packages']:
        digest = package['sha256']
        if not re.fullmatch('[0-9a-f]{64}', digest) or package['architecture'] not in ['all', 'amd64']:
            raise ValueError('Invalid package digest/architecture')
        uri = by_file[package['filename']]
        parsed = urlparse(uri[0])
        if (parsed.scheme != 'https' or not reviewed_locator(parsed) or
                parsed.username or parsed.password or parsed.port or parsed.query or parsed.fragment or
                '..' in unquote(parsed.path).split('/') or int(uri[2]) != package['bytes']):
            raise ValueError('Unreviewed package locator/size')
        if not any(unquote(parsed.path).endswith('/' + path) for path in package['authenticated_index_paths']):
            raise ValueError('URI differs from authenticated index path')
        result.append(dict(package, url=uri[0], cache_filename=digest + '.deb'))
    if len({p['package'] for p in result}) != len(result):
        raise ValueError('Duplicate package selection')
    return result


def verify(path, package):
    data = path.read_bytes()
    if len(data) != package['bytes'] or sha(data) != package['sha256'] or not data.startswith(b'!<arch>\n'):
        raise ValueError('Package size, SHA-256 or Debian archive magic differs: ' + package['package'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['lock', 'review', 'uri-log', 'cache', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--fetch', action='store_true', help='Allow unauthenticated public HTTPS downloads; no retry')
    args = parser.parse_args()
    packages = specification(args.lock, args.review, args.uri_log)
    args.cache.mkdir(parents=True, exist_ok=True, mode=0o700)

    def acquire(package):
        target = args.cache / package['cache_filename']
        try:
            acquired = False
            if not target.exists():
                if not args.fetch:
                    raise ValueError('Locked payload absent; explicit --fetch required')
                temporary = target.with_suffix('.partial')
                # Disable curl startup files and redirect following. The approved
                # APT locations must supply the exact authenticated bytes directly.
                command = ['curl', '--disable', '--fail', '--silent', '--show-error',
                           '--proto', '=https', '--connect-timeout', '10', '--max-time', '120',
                           '--max-filesize', str(package['bytes']), '--output', str(temporary), package['url']]
                run = subprocess.run(command, capture_output=True)
                if run.returncode:
                    temporary.unlink(missing_ok=True)
                    raise ValueError('Public payload download failed, curl exit ' + str(run.returncode))
                try:
                    verify(temporary, package)
                    temporary.chmod(0o600)
                    temporary.replace(target)
                    acquired = True
                finally:
                    temporary.unlink(missing_ok=True)
            verify(target, package)
            return dict(package, private_path=str(target.resolve()), status='payload_verified', downloaded=acquired)
        except (ValueError, OSError) as error:
            return dict(package, status='failed', reason=str(error))

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(acquire, packages))
    report = {'schema_version': 1, 'lock_sha256': sha(args.lock.read_bytes()),
              'review_sha256': sha(args.review.read_bytes()), 'uri_log_sha256': sha(args.uri_log.read_bytes()),
              'consumer_sha256': sha(Path(__file__).read_bytes()), 'packages': results,
              'all_payloads_verified': all(row['status'] == 'payload_verified' for row in results),
              'total_bytes': sum(row['bytes'] for row in results), 'packages_installed': False,
              'resolver_executed': False, 'automatic_retries': 0, 'aws_actions': False,
              'fixed_version_install_replay_tested': False, 'ami_runtime_validated': False,
              'deployment_groups_enabled': []}
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ['all_payloads_verified', 'total_bytes', 'packages_installed',
                                                 'fixed_version_install_replay_tested']}))
    if not report['all_payloads_verified']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
