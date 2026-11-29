#!/usr/bin/env python3
"""Build a pinned local PostgreSQL fixture inside the immutable data-reader image.

This explicitly invoked rehearsal uses no network, TCP, cloud API, Terraform or
production input. The caller must supply the already verified source tarball,
staged Git inputs and a fresh private output path. The local server always stops.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile

from build_reference_schema_contracts import strip_comments

POSTGRES_SHA = 'e1a64a87a46b825b88c082e4518161a47aab53c45694964f8ba1df28f7859f89'


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('postgres-source', 'source', 'lock', 'output'): p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--execute-local-rehearsal', action='store_true'); a = p.parse_args()
    if not a.execute_local_rehearsal: raise ValueError('Explicit local fixture execution required')
    os.umask(0o077)
    if a.output.exists() or any(p.is_symlink() for p in (a.output.absolute(), *a.output.absolute().parents)):
        raise ValueError('Fresh canonical private fixture directory required')
    if hashlib.sha256(a.postgres_source.read_bytes()).hexdigest() != POSTGRES_SHA:
        raise ValueError('PostgreSQL source archive differs from the pinned 15.19 bytes')
    a.output.mkdir(mode=0o700, parents=True)
    with tarfile.open(a.postgres_source) as archive:
        members = archive.getmembers()
        if len(members) > 30000 or sum(m.size for m in members) > 400 * 1024 * 1024 or any(Path(m.name).is_absolute() or '..' in Path(m.name).parts or not (m.isfile() or m.isdir()) for m in members):
            raise ValueError('Unexpected PostgreSQL source archive members')
        archive.extractall(a.output)
    source = a.output / 'postgresql-15.19'; install = a.output / 'install'
    def command(label, argv, *, input=None, cwd=None, timeout=180):
        result = subprocess.run(argv, cwd=cwd, input=input, capture_output=True, timeout=timeout, check=False)
        (a.output / (label + '.stdout')).write_bytes(result.stdout); (a.output / (label + '.stderr')).write_bytes(result.stderr)
        if result.returncode: raise RuntimeError('Local data fixture failed at ' + label + '; inspect fixture diagnostics')
        return result.stdout
    command('configure', [str(source / 'configure'), '--prefix=' + str(install), '--without-readline', '--without-zlib'], cwd=source)
    command('build', ['make', '-s', '-j2'], cwd=source, timeout=600)
    command('install', ['make', '-s', 'install'], cwd=source)
    os.environ['PATH'] = str(install / 'bin') + os.pathsep + os.environ['PATH']
    data, socket = a.output / 'data', a.output / 'socket'; socket.mkdir(mode=0o700)
    if len(str(socket)) > 80: raise ValueError('Short private Unix socket path required')
    for key in list(os.environ):
        if key.startswith('PG'): del os.environ[key]
    os.environ.update(PGHOST=str(socket), PGPORT='55439', PGUSER='postgres', TZ='UTC')
    command('initdb', ['initdb', '-D', str(data), '--username=postgres', '--auth=trust', '--no-locale', '--encoding=UTF8'])
    started = False
    try:
        command('start', ['pg_ctl', '-D', str(data), '-l', str(a.output / 'postgres.log'), '-o', "-h '' -k " + str(socket) + ' -p 55439', '-w', 'start'])
        started = True
        schema = json.loads((a.source / 'schema.json').read_bytes())['contracts']['mosip_master']
        roles = {'postgres', 'public'}
        for name, digest in schema['source_files_sha256'].items():
            path = a.source / 'ddl' / name; raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != digest: raise ValueError('DDL bytes changed')
            for role in re.findall(r'\b(?:OWNER\s+TO|GRANT[^;]+?\sTO)\s+([a-z_][a-z0-9_]*)\s*;', strip_comments(raw.decode()), re.I):
                role = role.lower()
                if role not in roles:
                    command('role-' + role, ['psql', '-X', '-w', '-v', 'ON_ERROR_STOP=1', '-d', 'postgres'], input=('CREATE ROLE "' + role + '" NOLOGIN;').encode()); roles.add(role)
        command('createdb', ['createdb', 'mosip_master'])
        setup = 'CREATE SCHEMA master; ALTER DATABASE mosip_master SET search_path=master,public;'
        command('schema', ['psql', '-X', '-w', '-v', 'ON_ERROR_STOP=1', '-d', 'mosip_master'], input=setup.encode())
        command('ddl', ['psql', '-X', '-w', '-v', 'ON_ERROR_STOP=1', '-d', 'mosip_master', '-f', str(a.source / 'ddl/db_scripts/mosip_master/ddl.sql')])
        source_record = json.loads((a.source / 'source.json').read_bytes())
        for name, digest in source_record['seed_files_sha256'].items():
            if hashlib.sha256((a.source / 'ddl' / name).read_bytes()).hexdigest() != digest:
                raise ValueError('Seed source bytes changed')
        seed_lower = datetime.datetime.now(datetime.timezone.utc).isoformat()
        command('seed', ['psql', '-X', '-w', '-v', 'ON_ERROR_STOP=1', '-d', 'mosip_master', '-f',
            str(a.source / 'ddl/db_scripts/mosip_master/dml.sql')], cwd=a.source / 'ddl/db_scripts/mosip_master')
        (a.output / 'seed-window.json').write_text(json.dumps({'seed_not_before': seed_lower,
            'seed_not_after': datetime.datetime.now(datetime.timezone.utc).isoformat()}) + '\n')
        command('consumer', [sys.executable, str(Path(__file__).with_name('build_reference_masterdata_contract.py')),
            '--source', str(a.source), '--lock', str(a.lock), '--socket', str(socket), '--output', str(a.output / 'consumer'),
            '--execute-local-consumer'], timeout=600)
        result = json.loads((a.output / 'consumer/result.json').read_bytes())
    finally:
        if started: command('stop', ['pg_ctl', '-D', str(data), '-m', 'immediate', '-w', 'stop'])
    result.update(local_server_stopped=True, postgres_source_sha256=POSTGRES_SHA, postgres_version='15.19',
                  network_required_during_rehearsal=False, tcp_listener_enabled=False, capacity_apply_performed=False)
    (a.output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))


if __name__ == '__main__': main()
