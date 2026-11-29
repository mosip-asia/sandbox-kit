#!/usr/bin/env python3
"""Stage exact Git blobs for the pinned initial-data reader; no deployment.

Existing caches are reused. Only --acquire permits fetching the two exact public
commits into bare caches. No branch/worktree or production input is created.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

from build_reference_schema_contracts import derive, strip_comments

IMAGE = 'sha256:72fa7caff319d45d379b50b1fe535be32d0c0df282a8ea38c385ee7d93ddc559'
WRITER_SHA = '582002078641b24c9bcf3e3fb5a8d58977773b0f7458bc9ed67378bb0d1cb23a'
ORDER_SHA = 'e18d7f9002838336e455d639702d9084d98dd089be34f18954346f276852b9a2'


def seed_operations(raw):
    """Accept only the reviewed TRUNCATE/COPY pairs, never arbitrary psql code."""
    clean = strip_comments(raw.decode())
    clean, count = re.subn(r'^\s*\\c\s+mosip_master\s*$', '', clean, flags=re.M)
    if count != 1: raise ValueError('Exact master seed database selection required')
    rows = []
    pattern = re.compile(r"\s*TRUNCATE\s+TABLE\s+(master\.[a-z_]+)\s+CASCADE\s*;\s*\\COPY\s+(master\.[a-z_]+)\s*\(([^)]+)\)\s+FROM\s+'(\./dml/[a-z_-]+\.csv)'\s+delimiter\s+','\s+HEADER\s+csv\s*;", re.I)
    while clean.strip():
        match = pattern.match(clean)
        if not match or match[1] != match[2]: raise ValueError('Unreviewed seed SQL operation')
        columns = [c.strip().lower() for c in match[3].split(',')]
        if len(set(columns)) != len(columns) or any(not re.fullmatch('[a-z_][a-z0-9_]*', c) for c in columns):
            raise ValueError('Plain exact seed columns required')
        rows.append({'table': match[1], 'columns': columns, 'path': 'db_scripts/mosip_master/' + match[4].removeprefix('./')})
        clean = clean[match.end():]
    if len(rows) != 15: raise ValueError('Pinned fifteen-table seed source set changed')
    return rows


def prepare(lock_path, cache, output, acquire=False):
    raw = lock_path.read_bytes(); lock = json.loads(raw)
    source = next(r for r in lock['resolved_config_data_sources'] if r['purpose'] == 'masterdata-loader')
    schema_source = next(r for r in lock['resolved_config_data_sources'] if r['purpose'] == 'schema:mosip_master')
    images = [r for r in lock['reference_image_manifests'] if r['repository'] == 'mosipid/masterdata-loader']
    if len(images) != 1 or images[0]['linux_amd64_digest'] != IMAGE:
        raise ValueError('Masterdata consumer requires a new source review')
    cache.mkdir(parents=True, exist_ok=True, mode=0o700)
    repos = {}
    for row in (source, schema_source):
        if row['status'] != 'resolved' or not re.fullmatch('[0-9a-f]{40}', row['commit']) or not re.fullmatch(r'https://github\.com/mosip/[A-Za-z0-9._-]+(?:\.git)?', row['repository']):
            raise ValueError('Exact reviewed public source commit required')
        matches = list(cache.glob('*-' + row['commit'] + '.git'))
        if not matches and acquire:
            repo = cache / ('data-adapter-' + row['commit'] + '.git')
            subprocess.run(['git', 'init', '--bare', str(repo)], check=True, capture_output=True)
            subprocess.run(['git', '-c', 'credential.helper=', '-c', 'http.followRedirects=false', '--git-dir=' + str(repo),
                            'fetch', '--no-tags', '--depth=1', row['repository'], row['commit']], check=True, capture_output=True, timeout=180)
            matches = [repo]
        if len(matches) != 1:
            raise ValueError('Exactly one retained source cache per commit required')
        repo = matches[0]
        commit = subprocess.check_output(['git', '--no-replace-objects', '--git-dir=' + str(repo), 'cat-file', 'commit', row['commit']])
        if hashlib.sha1(b'commit ' + str(len(commit)).encode() + b'\0' + commit).hexdigest() != row['commit']:
            raise ValueError('Source commit bytes changed')
        repos[row['purpose']] = repo
    if output.exists() or any(p.is_symlink() for p in (output, *output.parents)):
        raise ValueError('Fresh canonical source staging directory required')
    output.mkdir(parents=True, mode=0o700)
    contract = derive(lock, cache, {'mosip_master'})['mosip_master']
    schema_packet = {'schema_version': 1, 'lock_sha256': hashlib.sha256(raw).hexdigest(), 'contracts': {'mosip_master': contract},
                     'runtime_accepted': False, 'source_scripts_executed': False}
    schema_raw = (json.dumps(schema_packet, sort_keys=True, indent=2) + '\n').encode()
    (output / 'schema.json').write_bytes(schema_raw)
    def blob(repo, commit, name):
        entry = subprocess.check_output(['git', '--no-replace-objects', '--git-dir=' + str(repo), 'ls-tree', commit, '--', name]).decode().strip()
        if not re.fullmatch(r'100644 blob [0-9a-f]{40}\t' + re.escape(name), entry):
            raise ValueError('Source input must be one regular Git blob')
        oid = entry.split()[2]
        value = subprocess.check_output(['git', '--no-replace-objects', '--git-dir=' + str(repo), 'cat-file', 'blob', oid])
        if hashlib.sha1(b'blob ' + str(len(value)).encode() + b'\0' + value).hexdigest() != oid:
            raise ValueError('Source blob bytes changed')
        return value
    for name, expected in contract['source_files_sha256'].items():
        value = blob(repos['schema:mosip_master'], schema_source['commit'], name)
        if hashlib.sha256(value).hexdigest() != expected: raise ValueError('Schema source mismatch')
        target = output / 'ddl' / name; target.parent.mkdir(parents=True, exist_ok=True, mode=0o700); target.write_bytes(value)
    dml_path = 'db_scripts/mosip_master/dml.sql'
    dml_raw = blob(repos['schema:mosip_master'], schema_source['commit'], dml_path)
    seeds = seed_operations(dml_raw)
    seed_files = {}
    for name in [dml_path, *[row['path'] for row in seeds]]:
        value = blob(repos['schema:mosip_master'], schema_source['commit'], name)
        seed_files[name] = hashlib.sha256(value).hexdigest()
        target = output / 'ddl' / name; target.parent.mkdir(parents=True, exist_ok=True, mode=0o700); target.write_bytes(value)
    names = subprocess.check_output(['git', '--no-replace-objects', '--git-dir=' + str(repos['masterdata-loader']), 'ls-tree', '-r', '--name-only', source['commit']]).decode().splitlines()
    names = [n for n in names if n.startswith('mosip_master/xlsx/')]
    if len(names) != 37 or any(not re.fullmatch(r'mosip_master/xlsx/[a-z_]+\.xlsx', n) for n in names):
        raise ValueError('The reviewed 37-workbook source set changed')
    files = {}
    for name in names:
        value = blob(repos['masterdata-loader'], source['commit'], name)
        files[Path(name).name] = hashlib.sha256(value).hexdigest()
        target = output / 'xlsx' / Path(name).name; target.parent.mkdir(exist_ok=True, mode=0o700); target.write_bytes(value)
    record = {'data_source': {k: source[k] for k in ('commit', 'repository')},
              'schema_source': {k: schema_source[k] for k in ('commit', 'repository')},
              'files_sha256': files, 'seed_files_sha256': seed_files, 'schema_packet_sha256': hashlib.sha256(schema_raw).hexdigest(),
              'consumer_digest': IMAGE, 'writer_sha256': WRITER_SHA, 'table_order_sha256': ORDER_SHA}
    (output / 'source.json').write_text(json.dumps(record, sort_keys=True, indent=2) + '\n')
    return record


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('lock', 'git-cache', 'output'): p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--acquire', action='store_true'); a = p.parse_args()
    result = prepare(a.lock.absolute(), a.git_cache.absolute(), a.output.absolute(), a.acquire)
    print(json.dumps({'workbooks': len(result['files_sha256']), 'production_runtime_accepted': False}))


if __name__ == '__main__': main()
