"""The locked source Git repositories the reference schema contracts are derived from, fetched on the runner by their pinned commits.

`prepare_reference_masterdata_sources.prepare` acquires the two repositories the masterdata loader needs (the data and the master schema).
The platform compile also derives the contracts of every other locked database (`build_reference_schema_contracts.derive` demands one
retained repository per schema source pin), which the operator's checkout held in `private/locked-source-git`. Run 45058362768 failed at
`platform_review` with "One retained Git repository required per source pin" because the runner's staged cache held only the two.
This acquires the rest the same way and with the same limits: a bare repository per distinct pinned commit, one shallow fetch of exactly
that commit from the pinned https://github.com/mosip/ repository, no credential helper and no redirects, and the commit object must hash
to the pinned id before the repository is used."""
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
