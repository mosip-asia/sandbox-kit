#!/usr/bin/env python3
"""Acquire exact public source commits into private bare repositories as data.

No source worktree is created, no tag/branch is resolved, and no upstream code or
Git hook is executed. Public credential-free fetches retain sanitized outcomes.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ['lock', 'cache', 'output']:
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args()
    raw = a.lock.read_bytes()
    lock = json.loads(raw)
    sources = lock['resolved_config_data_sources']
    a.cache.mkdir(parents=True, exist_ok=True, mode=0o700)
    requests = {}
    for source in sources:
        repo, commit = source['repository'], source['commit']
        if source['status'] != 'resolved' or not re.fullmatch(r'https://github\.com/mosip/[A-Za-z0-9_.-]+', repo) or not re.fullmatch('[0-9a-f]{40}', commit):
            p.error('Unresolved or unsupported public source')
        requests.setdefault((repo, commit), []).append(source['purpose'])
    env = dict(os.environ, GIT_TERMINAL_PROMPT='0')
    env.pop('GIT_ASKPASS', None)
    env.pop('SSH_ASKPASS', None)

    def acquire(item):
        (repo, commit), purposes = item
        directory = a.cache/(hashlib.sha256(repo.encode()).hexdigest()[:16] + '-' + commit + '.git')
        record = {'repository': repo, 'commit': commit, 'purposes': sorted(purposes),
                  'private_repository_path': str(directory.resolve())}
        command_prefix = ['git', '-c', 'credential.helper=', '-c', 'core.askPass=',
                          '-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false',
                          '-c', 'http.extraHeader=', '-c', 'http.https://github.com/.extraHeader=',
                          '-c', 'http.cookieFile=/dev/null']
        try:
            if not directory.exists():
                directory.mkdir(mode=0o700)
                subprocess.run(command_prefix + ['init', '--bare', '--quiet', str(directory)],
                               env=env, check=True, capture_output=True, timeout=30)
            prefix = command_prefix + ['-C', str(directory)]
            present = subprocess.run(prefix + ['cat-file', '-e', commit + '^{commit}'], env=env, capture_output=True)
            if present.returncode:
                result = subprocess.run(prefix + ['fetch', '--quiet', '--no-tags', '--depth=1', repo, commit],
                                        env=env, capture_output=True, timeout=300)
                record['fetch_exit_code'] = result.returncode
                record['fetch_log_sha256'] = hashlib.sha256(result.stdout + result.stderr).hexdigest()
                if result.returncode:
                    raise ValueError('Exact public commit fetch failed')
            else:
                record['fetch_exit_code'] = None
                record['cache_reused'] = True
            data = subprocess.check_output(prefix + ['cat-file', 'commit', commit], env=env)
            assert hashlib.sha1(b'commit ' + str(len(data)).encode() + b'\0' + data).hexdigest() == commit
            tree = subprocess.check_output(prefix + ['rev-parse', commit + '^{tree}'], env=env, text=True).strip()
            record.update(status='exact_commit_cached', tree=tree, commit_object_sha256=hashlib.sha256(data).hexdigest())
        except Exception as error:
            record.update(status='blocked', reason=type(error).__name__ + ': exact source acquisition failed; no code executed')
        return record
    with ThreadPoolExecutor(max_workers=4) as pool:
        records = list(pool.map(acquire, requests.items()))
    report = {'lock_sha256': hashlib.sha256(raw).hexdigest(), 'sources': records,
              'all_acquired': all(r['status'] == 'exact_commit_cached' for r in records),
              'source_purposes': len(sources), 'source_worktrees_created': False, 'upstream_code_executed': False,
              'stored_credentials_read': False, 'cloud_access': False,
              'collector_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    a.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'source_purposes': len(sources), 'unique_checkouts': len(records), 'all_acquired': report['all_acquired']}))
    if not report['all_acquired']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
