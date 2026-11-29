#!/usr/bin/env python3
"""Derive column, key and CHECK contracts from exact locked PostgreSQL DDL Git objects.

No source script is executed. These contracts cover columns/types/nullability, primary/unique/foreign keys and
source text-membership CHECKs. Indexes, defaults, grants, seed data and migration
history remain outside this schema projection.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess

IDENTIFIER = r'[a-z_][a-z0-9_]*'


def strip_comments(text):
    output, quote, i = [], None, 0
    while i < len(text):
        char = text[i]
        if quote:
            output.append(char)
            if char == quote:
                if i + 1 < len(text) and text[i + 1] == quote:
                    output.append(text[i + 1]); i += 2; continue
                quote = None
        elif char in "'\"":
            quote = char; output.append(char)
        elif text.startswith('--', i):
            end = text.find('\n', i)
            if end == -1: end = len(text)
            output.append(' '); i = end; continue
        elif text.startswith('/*', i):
            end = text.find('*/', i + 2)
            if end == -1: raise ValueError('Unterminated SQL comment')
            if '/*' in text[i + 2:end]: raise ValueError('Nested SQL comments unsupported')
            output.append(' '); i = end + 2; continue
        else: output.append(char)
        i += 1
    if quote: raise ValueError('Unterminated SQL literal')
    return ''.join(output)


def split_fields(text):
    fields, start, depth, quote, i = [], 0, 0, None, 0
    while i < len(text):
        char = text[i]
        if quote:
            if char == quote:
                if i + 1 < len(text) and text[i + 1] == quote:
                    i += 2; continue
                quote = None
        elif char in "'\"": quote = char
        elif char == '(': depth += 1
        elif char == ')':
            depth -= 1
            if depth < 0: raise ValueError('Unbalanced DDL')
        elif char == ',' and depth == 0:
            fields.append(text[start:i].strip()); start = i + 1
        i += 1
    if depth or quote: raise ValueError('Unbalanced DDL')
    fields.append(text[start:].strip())
    return fields


def normalized_type(raw):
    value = re.sub(r'\s+', ' ', raw.strip().lower())
    value = re.sub(r'\s*\(\s*', '(', value)
    value = re.sub(r'\s*,\s*', ',', value)
    value = re.sub(r'\s*\)', ')', value)
    aliases = {'timestamp': 'timestamp without time zone', 'time': 'time without time zone',
               'int': 'integer', 'int4': 'integer', 'int8': 'bigint', 'int2': 'smallint',
               'serial': 'integer', 'bigserial': 'bigint', 'smallserial': 'smallint',
               'bool': 'boolean', 'float8': 'double precision'}
    value = aliases.get(value, value)
    value = re.sub(r'^varchar(?=\(|$)', 'character varying', value)
    value = re.sub(r'^char(?=\(|$)', 'character', value)
    value = re.sub(r'^decimal(?=\(|$)', 'numeric', value)
    if not re.fullmatch(r'(?:character varying(?:\(\d+\))?|character\(\d+\)|numeric(?:\(\d+(?:,\d+)?\))?|timestamp(?:\(\d+\))? (?:with|without) time zone|time(?:\(\d+\))? without time zone|integer|bigint|smallint|boolean|bytea|text|jsonb?|date|double precision|real|uuid)', value):
        raise ValueError('Unsupported source column type: ' + value)
    return value


def parse_tables(sql):
    # Pinned DDL uses line/block comments outside literals. Reject dollar-quoted
    # bodies in table definitions; functions elsewhere are outside this scope.
    clean = strip_comments(sql)
    tables = {}
    starts = list(re.finditer(r'\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(' + IDENTIFIER + r'\.' + IDENTIFIER + r')\s*\(', clean, re.I))
    if len(starts) != len(re.findall(r'\bCREATE\s+TABLE\b', clean, re.I)):
        raise ValueError('Unsupported CREATE TABLE declaration')
    for match in starts:
        begin = match.end(); depth = 1; quote = None; i = begin
        while i < len(clean) and depth:
            char = clean[i]
            if quote:
                if char == quote:
                    if i + 1 < len(clean) and clean[i + 1] == quote: i += 2; continue
                    quote = None
            elif char in "'\"": quote = char
            elif char == '(': depth += 1
            elif char == ')': depth -= 1
            i += 1
        if depth or quote: raise ValueError('Unterminated CREATE TABLE')
        body = clean[begin:i - 1]
        if '$' in body or '\\' in body: raise ValueError('Unsupported table literal syntax')
        columns, primary = [], set()
        for field in split_fields(body):
            if re.match(r'^(?:CONSTRAINT|PRIMARY|FOREIGN|UNIQUE|CHECK)\b', field, re.I):
                pk = re.search(r'\bPRIMARY\s+KEY\s*\(([^)]+)\)', field, re.I)
                if pk:
                    keys = [key.strip().lower() for key in pk.group(1).split(',')]
                    if any(not re.fullmatch(IDENTIFIER, k) for k in keys): raise ValueError('Unsupported primary key')
                    primary.update(keys)
                continue
            column = re.fullmatch('(' + IDENTIFIER + r')\s+(.+)', field, re.S | re.I)
            if not column: raise ValueError('Unsupported source column declaration')
            name, tail = column.groups()
            parts = re.split(r'\s+(?=NOT\s+NULL\b|NULL\b|DEFAULT\b|PRIMARY\s+KEY\b|UNIQUE\b|REFERENCES\b|CHECK\b|COLLATE\b)', tail, maxsplit=1, flags=re.I)
            dtype = normalized_type(parts[0])
            constraints = re.sub(r"'(?:''|[^'])*'", "''", tail)
            nullable = not re.search(r'\bNOT\s+NULL\b|\bPRIMARY\s+KEY\b', constraints, re.I)
            columns.append({'name': name.lower(), 'type': dtype, 'nullable': nullable})
        for column in columns:
            if column['name'] in primary: column['nullable'] = False
        if not columns or len({c['name'] for c in columns}) != len(columns) or not primary.issubset({c['name'] for c in columns}):
            raise ValueError('Incomplete or duplicate source columns')
        name = match.group(1).lower()
        if name in tables: raise ValueError('Duplicate source table')
        tables[name] = columns
    return tables


def apply_column_alterations(sql, tables):
    clean = strip_comments(sql)
    for match in re.finditer(r'\bALTER\s+TABLE\s+(?:ONLY\s+)?(' + IDENTIFIER + r'(?:\.' + IDENTIFIER + r')?)\s+([^;]+);', clean, re.I | re.S):
        name, operation = match.group(1).lower(), match.group(2).strip()
        if re.match(r'^(?:ADD\s+(?:CONSTRAINT|FOREIGN)|OWNER\s+TO|SET\s*\(|DROP\s+CONSTRAINT)', operation, re.I):
            if re.search(r'\bPRIMARY\s+KEY\b', operation, re.I):
                raise ValueError('ALTER primary-key nullability needs explicit support')
            continue
        alter = re.fullmatch(r'ALTER\s+COLUMN\s+(' + IDENTIFIER + r')\s+TYPE\s+(.+)', operation, re.I | re.S)
        if not alter or name not in tables:
            raise ValueError('Unsupported structural ALTER TABLE: ' + name + ' ' + operation)
        column, dtype = alter.groups()
        matches = [c for c in tables[name] if c['name'] == column.lower()]
        if len(matches) != 1: raise ValueError('ALTER references an unknown column')
        matches[0]['type'] = normalized_type(dtype)


def derive(lock, cache, databases=None, esignet=False):
    rows = [r for r in lock['resolved_config_data_sources'] if r['purpose'].startswith('schema:')]
    count = 1 if esignet else 15
    if esignet and (len(rows) != 1 or rows[0]['purpose'] != 'schema:mosip_esignet' or
                    rows[0]['repository'] != 'https://github.com/mosip/esignet' or
                    rows[0]['commit'] != '4a1055b70c9c1c0ec764b92c9a02d38778d5f509'):
        raise ValueError('Only the pinned eSignet schema may use the independent schema path')
    if len(rows) != count or len({r['purpose'] for r in rows}) != count:
        raise ValueError('Expected exact locked fifteen-database schema set')
    if databases is not None:
        selected = set(databases)
        if not selected or not selected.issubset({r['purpose'].split(':')[1] for r in rows}):
            raise ValueError('Explicit subset of locked database names required')
        rows = [r for r in rows if r['purpose'].split(':')[1] in selected]
    contracts = {}
    for row in rows:
        if row['status'] != 'resolved' or not re.fullmatch('[0-9a-f]{40}', row['commit']):
            raise ValueError('Resolved immutable schema source required')
        candidates = list(cache.glob('*-' + row['commit'] + '.git'))
        if len(candidates) != 1: raise ValueError('One retained Git repository required per source pin')
        repository = candidates[0]
        def git(*args):
            return subprocess.check_output(['git', '--no-replace-objects', '-c', 'core.hooksPath=/dev/null', '--git-dir=' + str(repository), *args], stderr=subprocess.PIPE)
        commit = git('cat-file', 'commit', row['commit'])
        if hashlib.sha1(b'commit ' + str(len(commit)).encode() + b'\0' + commit).hexdigest() != row['commit']:
            raise ValueError('Schema Git commit digest mismatch')
        db = row['purpose'].split(':')[1]
        base = PurePosixPath('db_scripts') / db
        files, active, tables, texts = {}, set(), {}, []
        def visit(path):
            name = str(path)
            if path.is_absolute() or '..' in path.parts or not name.startswith(str(base) + '/'):
                raise ValueError('DDL include escaped its locked database directory')
            if name in active or name in files: raise ValueError('Cyclic or repeated DDL include')
            active.add(name)
            entry = git('ls-tree', row['commit'], '--', name).decode().strip()
            if not re.fullmatch(r'100644 blob [0-9a-f]{40}\t' + re.escape(name), entry):
                raise ValueError('DDL must be one regular locked Git blob')
            oid = entry.split()[2]
            raw = git('cat-file', 'blob', oid)
            if hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() != oid:
                raise ValueError('Schema Git blob digest mismatch')
            text = raw.decode()
            if esignet:
                # The pinned db.sql selects esignet as the database search path.
                # Qualify its unqualified DDL only for parser input, never SQL execution.
                text = re.sub(r'\b(CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?|ALTER\s+TABLE(?:\s+ONLY)?)\s+(' + IDENTIFIER + r')(?![a-z0-9_.])',
                              r'\1 esignet.\2', strip_comments(text), flags=re.I)
            texts.append(text); files[name] = hashlib.sha256(raw).hexdigest()
            local = parse_tables(text)
            if set(local).intersection(tables): raise ValueError('Duplicate included table')
            tables.update(local)
            for line in text.splitlines():
                line = line.strip()
                if not line.startswith('\\'): continue
                if re.fullmatch(r'\\c\s+' + re.escape(db) + r'(?:\s+postgres)?\s*', line): continue
                include = re.fullmatch(r'\\(ir|i)\s+([a-zA-Z0-9_./-]+)\s*', line)
                if not include: raise ValueError('Unsupported psql schema meta-command: ' + line)
                visit((path.parent if include[1] == 'ir' else base) / include[2])
            apply_column_alterations(text, tables)
            active.remove(name)
        visit(base / 'ddl.sql')
        if not tables: raise ValueError('No declared tables found in schema include closure')
        from build_reference_constraints import derive_constraints, derive_checks
        constraints = derive_constraints(texts, tables)
        contracts[db] = {'check_constraints': derive_checks(texts, tables), 'constraints': constraints, 'database': db, 'version': row['commit'], 'repository': row['repository'],
                         'source_files_sha256': dict(sorted(files.items())), 'tables': dict(sorted(tables.items())),
                         'scope': 'exact columns/types/nullability and primary/unique/foreign-key and text-membership CHECK semantics',
                         'excluded': ['defaults', 'indexes', 'grants', 'seed data', 'migration history']}
        if esignet:
            bootstrap = git('show', row['commit'] + ':' + str(base / 'db.sql'))
            if hashlib.sha256(bootstrap).hexdigest() != '243d1217fa1077c99e5cea1a4268ee9ac40e436f0a9eefe688ddd275d3f9d0ef':
                raise ValueError('eSignet database search-path/bootstrap source changed')
            contracts[db]['source_files_sha256'][str(base / 'db.sql')] = hashlib.sha256(bootstrap).hexdigest()
    return contracts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lock', required=True, type=Path)
    parser.add_argument('--git-cache', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    raw = args.lock.read_bytes(); contracts = derive(json.loads(raw), args.git_cache)
    packet = {'schema_version': 1, 'lock_sha256': hashlib.sha256(raw).hexdigest(), 'contracts': contracts,
              'runtime_accepted': False, 'source_scripts_executed': False}
    with args.output.open('x') as stream: json.dump(packet, stream, indent=2); stream.write('\n')
    print(json.dumps({'databases': len(contracts), 'tables': sum(len(c['tables']) for c in contracts.values()), 'runtime_accepted': False}))


if __name__ == '__main__': main()
