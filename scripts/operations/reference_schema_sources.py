"""Fetch every pinned source repository needed by the reference schema contracts.

Use one bare repository per distinct commit, fetched from the locked MOSIP GitHub
URL without credential helpers or redirects. Verify each commit before use."""
import hashlib
from pathlib import Path
import re
import subprocess

REPOSITORY = re.compile(r'https://github\.com/mosip/[A-Za-z0-9._-]+(?:\.git)?')
FETCH_TIMEOUT = 180


def schema_rows(lock):
    rows = [r for r in lock['resolved_config_data_sources'] if r['purpose'].startswith('schema:')]
    for row in rows:
        if row['status'] != 'resolved' or not re.fullmatch('[0-9a-f]{40}', row['commit']) or not REPOSITORY.fullmatch(row['repository']):
            raise ValueError('Exact reviewed public source commit required')
    return rows


def acquire(lock, cache, run=subprocess.run, check_output=subprocess.check_output):
    """Make `cache` hold one bare repository per distinct locked schema commit; return the commits it fetched (existing ones are reused)."""
    cache = Path(cache)
    cache.mkdir(parents=True, exist_ok=True, mode=0o700)
    fetched = []
    for commit, repository in sorted({r['commit']: r['repository'] for r in schema_rows(lock)}.items()):
        matches = list(cache.glob('*-' + commit + '.git'))
        if len(matches) > 1:
            raise ValueError('Exactly one retained source cache per commit required')
        if not matches:
            repo = cache / ('schema-source-' + commit + '.git')
            run(['git', 'init', '--bare', str(repo)], check=True, capture_output=True)
            run(['git', '-c', 'credential.helper=', '-c', 'http.followRedirects=false', '--git-dir=' + str(repo),
                 'fetch', '--no-tags', '--depth=1', repository, commit], check=True, capture_output=True, timeout=FETCH_TIMEOUT)
            matches = [repo]
            fetched.append(commit)
        body = check_output(['git', '--no-replace-objects', '--git-dir=' + str(matches[0]), 'cat-file', 'commit', commit])
        if hashlib.sha1(b'commit ' + str(len(body)).encode() + b'\0' + body).hexdigest() != commit:
            raise ValueError('Source commit bytes changed')
    return fetched
